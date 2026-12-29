from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Callable

from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    _paginate,
    caller_partition,
    cloudfront_region,
    collect_region_inventory,
    default_client_factory,
    list_enabled_regions,
    resolve_account_id,
    skip_global_accelerator,
)
from aws_ip_lookup.dnsresolve import normalize_dns
from aws_ip_lookup.endpoint_lookup import _cache_groups, _rds_groups
from aws_ip_lookup.frontends import (
    _describe_target,
    _group_labels,
    _targets_for_rule,
    canonical_elb_dns,
)
from aws_ip_lookup.models import IpRecord, ScanIssue
from aws_ip_lookup.scoped import _name_from_tags, _public_ip_kind
from aws_ip_lookup.snapshot import Snapshot

ClientFactoryBuilder = Callable[[AccountTarget], ClientFactory]


def _account_record(target: AccountTarget, account_id: str, generated_at: str) -> dict[str, str]:
    return {
        "account_label": target.label,
        "account_id": account_id,
        "profile": target.profile,
        "generated_at": generated_at,
    }


def build_snapshot(
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    workers: int = 12,
    client_factory_builder: ClientFactoryBuilder | None = None,
) -> Snapshot:
    generated_at = datetime.now(timezone.utc).isoformat()
    snapshot = Snapshot(generated_at=generated_at)
    jobs: list[tuple[AccountTarget, ClientFactory, str, str]] = []

    for target in targets:
        account_id = target.account_id
        try:
            factory = (client_factory_builder or default_client_factory)(target)
            partition = caller_partition(factory)
            account_id = target.account_id or resolve_account_id(factory)
            target_regions = regions or list_enabled_regions(factory)
        except (BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound, RuntimeError) as exc:
            snapshot.issues.append(ScanIssue(target.label, "-", str(exc), account_id))
            if account_id:
                snapshot.accounts.append(_account_record(target, account_id, generated_at))
            continue

        snapshot.accounts.append(_account_record(target, account_id, generated_at))
        _collect_global_frontends(factory, target, account_id, snapshot, partition)

        for region in target_regions:
            jobs.append((target, factory, account_id, region))
            snapshot.scanned.append(
                {
                    "account_label": target.label,
                    "account_id": account_id,
                    "region": region,
                    "profile": target.profile,
                }
            )

    def run(job: tuple[AccountTarget, ClientFactory, str, str]) -> dict[str, Any]:
        target, factory, account_id, region = job
        print(f"导出快照 {target.label} / {region}", file=sys.stderr)
        return _collect_region(factory, target, account_id, region)

    collected_ips: list[IpRecord] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(run, job) for job in jobs]
        for future in as_completed(futures):
            result = future.result()
            collected_ips.extend(result["ips"])
            snapshot.instances.extend(result["instances"])
            snapshot.load_balancers.extend(result["load_balancers"])
            snapshot.frontends.extend(result["frontends"])
            snapshot.security_groups.extend(result["security_groups"])
            snapshot.endpoints.extend(result["endpoints"])
            snapshot.issues.extend(result["issues"])

    snapshot.ips = collected_ips
    return snapshot


def _issue(target: AccountTarget, account_id: str, region: str, exc: Exception) -> ScanIssue:
    return ScanIssue(target.label, region, str(exc), account_id)


def _collect_token_pages(
    fetch: Callable[..., dict[str, Any]],
    items_key: str,
    *,
    token_key: str,
    token_param: str,
    **base_kwargs: Any,
) -> list[Any]:
    items: list[Any] = []
    token = None
    while True:
        kwargs = dict(base_kwargs)
        if token:
            kwargs[token_param] = token
        page = fetch(**kwargs)
        items.extend(page.get(items_key) or [])
        token = page.get(token_key)
        if not token:
            break
    return items


def _snapshot_api_domains(client: Any, service: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if service == "apigateway":
        for item in _collect_token_pages(
            client.get_domain_names,
            "items",
            token_key="position",
            token_param="position",
        ):
            results.append(
                {
                    "domain": item.get("domainName", ""),
                    "regional": item.get("regionalDomainName", ""),
                    "cloudfront": item.get("distributionDomainName", ""),
                    "apis": [],
                }
            )
        return results

    for item in _collect_token_pages(
        client.get_domain_names,
        "Items",
        token_key="NextToken",
        token_param="NextToken",
    ):
        configs = item.get("DomainNameConfigurations") or []
        regional = ""
        if configs:
            regional = configs[0].get("ApiGatewayDomainName", "")
        results.append(
            {
                "domain": item.get("DomainName", ""),
                "regional": regional,
                "cloudfront": "",
                "apis": [],
            }
        )
    return results


def _snapshot_accelerator_endpoints(
    client: Any,
    accelerator_arn: str,
    issues: list[ScanIssue],
    label: str,
    account_id: str,
) -> list[str]:
    endpoints: list[str] = []
    try:
        listeners = _collect_token_pages(
            client.list_listeners,
            "Listeners",
            token_key="NextToken",
            token_param="NextToken",
            AcceleratorArn=accelerator_arn,
        )
    except (BotoCoreError, ClientError) as exc:
        issues.append(ScanIssue(label, "global", str(exc), account_id))
        return endpoints

    for listener in listeners:
        try:
            groups = _collect_token_pages(
                client.list_endpoint_groups,
                "EndpointGroups",
                token_key="NextToken",
                token_param="NextToken",
                ListenerArn=listener["ListenerArn"],
            )
        except (BotoCoreError, ClientError) as exc:
            issues.append(ScanIssue(label, "global", str(exc), account_id))
            continue
        for group in groups:
            for endpoint in group.get("EndpointDescriptions") or []:
                endpoint_id = endpoint.get("EndpointId", "")
                if endpoint_id:
                    endpoints.append(endpoint_id)
    return endpoints


def _collect_block(
    target: AccountTarget,
    account_id: str,
    region: str,
    collector: Callable[[], list[Any]],
) -> tuple[list[Any], ScanIssue | None]:
    try:
        return collector(), None
    except (BotoCoreError, ClientError) as exc:
        return [], _issue(target, account_id, region, exc)


def _extend_block(
    result: dict[str, Any],
    key: str,
    items: list[Any],
    issue: ScanIssue | None,
) -> None:
    result[key].extend(items)
    if issue:
        result["issues"].append(issue)


def _collect_global_frontends(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    snapshot: Snapshot,
    partition: str,
) -> None:
    if not skip_global_accelerator(partition):
        accelerators, ga_issues = _list_accelerators(factory, target, account_id)
        snapshot.frontends.extend(accelerators)
        snapshot.issues.extend(ga_issues)

    distributions, cf_issue = _collect_block(
        target,
        account_id,
        "global",
        lambda: _list_cloudfront(factory, target, account_id, partition),
    )
    if cf_issue:
        snapshot.issues.append(cf_issue)
    snapshot.frontends.extend(distributions)


def _collect_region(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "ips": [],
        "instances": [],
        "load_balancers": [],
        "frontends": [],
        "security_groups": [],
        "endpoints": [],
        "issues": [],
    }

    ips, issue = _collect_block(
        target,
        account_id,
        region,
        lambda: collect_region_inventory(
            factory,
            account_id=account_id,
            account_label=target.label,
            profile=target.profile,
            region=region,
        ),
    )
    _extend_block(result, "ips", ips, issue)

    instances, issue = _collect_block(
        target,
        account_id,
        region,
        lambda: _list_instances(factory, target, account_id, region),
    )
    _extend_block(result, "instances", instances, issue)

    balancers, issue = _collect_block(
        target,
        account_id,
        region,
        lambda: _list_elbv2_load_balancers(factory, target, account_id, region),
    )
    _extend_block(result, "load_balancers", balancers, issue)

    classic, issue = _collect_block(
        target,
        account_id,
        region,
        lambda: _list_classic_load_balancers(factory, target, account_id, region),
    )
    _extend_block(result, "load_balancers", classic, issue)

    for service, api_kind in (("apigateway", "apigateway"), ("apigatewayv2", "apigatewayv2")):
        frontends, issue = _collect_block(
            target,
            account_id,
            region,
            lambda service=service, api_kind=api_kind: _list_api_frontends(
                factory, target, account_id, region, service, api_kind
            ),
        )
        _extend_block(result, "frontends", frontends, issue)

    security_groups, issue = _collect_block(
        target,
        account_id,
        region,
        lambda: _list_security_groups(factory, target, account_id, region),
    )
    _extend_block(result, "security_groups", security_groups, issue)

    rds_endpoints, issue = _collect_block(
        target,
        account_id,
        region,
        lambda: _list_rds_endpoints(factory, target, account_id, region),
    )
    _extend_block(result, "endpoints", rds_endpoints, issue)

    cache_endpoints, issue = _collect_block(
        target,
        account_id,
        region,
        lambda: _list_cache_endpoints(factory, target, account_id, region),
    )
    _extend_block(result, "endpoints", cache_endpoints, issue)

    return result


def _list_cloudfront(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    partition: str,
) -> list[dict[str, Any]]:
    cloudfront = factory("cloudfront", cloudfront_region(partition))
    found: list[dict[str, Any]] = []
    marker = None
    while True:
        kwargs = {"Marker": marker} if marker else {}
        page = cloudfront.list_distributions(**kwargs)
        dist_list = page.get("DistributionList") or {}
        for item in dist_list.get("Items") or []:
            aliases = [normalize_dns(alias) for alias in (item.get("Aliases") or {}).get("Items") or []]
            domain = normalize_dns(item.get("DomainName", ""))
            match_names = _unique_names([domain, *aliases])
            found.append(
                {
                    "kind": "cloudfront",
                    "account_id": account_id,
                    "account_label": target.label,
                    "region": "global",
                    "id": item.get("Id", ""),
                    "name": domain,
                    "aliases": aliases,
                    "origins": [
                        origin.get("DomainName", "")
                        for origin in (item.get("Origins") or {}).get("Items") or []
                    ],
                    "match_names": match_names,
                }
            )
        if not dist_list.get("IsTruncated"):
            break
        marker = dist_list.get("NextMarker")
    return found


def _list_accelerators(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
) -> tuple[list[dict[str, Any]], list[ScanIssue]]:
    found: list[dict[str, Any]] = []
    issues: list[ScanIssue] = []
    try:
        client = factory("globalaccelerator", "us-west-2")
        accelerators = _collect_token_pages(
            client.list_accelerators,
            "Accelerators",
            token_key="NextToken",
            token_param="NextToken",
        )
    except (BotoCoreError, ClientError) as exc:
        return [], [_issue(target, account_id, "global", exc)]

    for item in accelerators:
        dns_name = normalize_dns(item.get("DnsName", ""))
        dual = normalize_dns(item.get("DualStackDnsName", "") or "")
        endpoints = _snapshot_accelerator_endpoints(
            client, item.get("AcceleratorArn", ""), issues, target.label, account_id
        )
        found.append(
            {
                "kind": "globalaccelerator",
                "account_id": account_id,
                "account_label": target.label,
                "region": "global",
                "id": item.get("AcceleratorArn", ""),
                "name": item.get("Name", dns_name),
                "dns_name": dns_name,
                "dualstack_dns_name": dual,
                "endpoints": endpoints,
                "match_names": _unique_names([dns_name, dual]),
            }
        )
    return found, issues


def _list_api_frontends(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
    service: str,
    api_kind: str,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    client = factory(service, region)
    for domain in _snapshot_api_domains(client, service):
        custom = normalize_dns(domain.get("domain", ""))
        regional = normalize_dns(domain.get("regional", ""))
        cloudfront = normalize_dns(domain.get("cloudfront", ""))
        found.append(
            {
                "kind": api_kind,
                "account_id": account_id,
                "account_label": target.label,
                "region": region,
                "id": domain.get("domain", ""),
                "name": domain.get("domain", ""),
                "dns_name": domain.get("regional") or domain.get("cloudfront") or "",
                "apis": domain.get("apis", []),
                "match_names": _unique_names([custom, regional, cloudfront]),
            }
        )
    return found


def _list_instances(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
) -> list[dict[str, Any]]:
    ec2 = factory("ec2", region)
    found: list[dict[str, Any]] = []
    for reservation in _paginate(ec2, "describe_instances", "Reservations"):
        for instance in reservation.get("Instances", []):
            public_ip = instance.get("PublicIpAddress", "")
            public_kind = ""
            allocation_id = ""
            if public_ip:
                public_kind, allocation_id = _public_ip_kind(ec2, public_ip)
            found.append(
                {
                    "account_id": account_id,
                    "account_label": target.label,
                    "profile": target.profile,
                    "region": region,
                    "instance_id": instance.get("InstanceId", ""),
                    "name": _name_from_tags(instance.get("Tags")),
                    "state": (instance.get("State") or {}).get("Name", ""),
                    "instance_type": instance.get("InstanceType", ""),
                    "private_ip": instance.get("PrivateIpAddress", ""),
                    "public_ip": public_ip,
                    "public_ip_kind": public_kind,
                    "allocation_id": allocation_id,
                    "vpc_id": instance.get("VpcId", ""),
                    "subnet_id": instance.get("SubnetId", ""),
                    "security_groups": [
                        f"{group.get('GroupId', '')} ({group.get('GroupName', '')})".strip()
                        for group in instance.get("SecurityGroups") or []
                        if group.get("GroupId")
                    ],
                }
            )
    return found


def _list_elbv2_load_balancers(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    elbv2 = factory("elbv2", region)
    paginator = elbv2.get_paginator("describe_load_balancers")
    for page in paginator.paginate():
        for balancer in page.get("LoadBalancers", []):
            frontend = {
                "kind": balancer.get("Type", "application"),
                "account_id": account_id,
                "account_label": target.label,
                "region": region,
                "id": balancer.get("LoadBalancerArn", ""),
                "name": balancer.get("LoadBalancerName", ""),
                "dns_name": canonical_elb_dns(balancer.get("DNSName", "")),
                "scheme": balancer.get("Scheme", ""),
                "state": (balancer.get("State") or {}).get("Code", ""),
                "vpc_id": balancer.get("VpcId", ""),
                "availability_zones": [
                    item.get("ZoneName", "")
                    for item in balancer.get("AvailabilityZones") or []
                    if item.get("ZoneName")
                ],
                "security_groups": _group_labels(
                    factory, region, list(balancer.get("SecurityGroups") or [])
                ),
                "instances": [],
            }
            frontend["listeners"] = _snapshot_listeners(factory, frontend)
            found.append(frontend)
    return found


def _list_classic_load_balancers(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    classic_client = factory("elb", region)
    for balancer in _collect_token_pages(
        classic_client.describe_load_balancers,
        "LoadBalancerDescriptions",
        token_key="NextMarker",
        token_param="Marker",
    ):
        instance_ids = [item.get("InstanceId", "") for item in balancer.get("Instances") or []]
        frontend = {
            "kind": "classic",
            "account_id": account_id,
            "account_label": target.label,
            "region": region,
            "id": balancer.get("LoadBalancerName", ""),
            "name": balancer.get("LoadBalancerName", ""),
            "dns_name": canonical_elb_dns(balancer.get("DNSName", "")),
            "scheme": balancer.get("Scheme", ""),
            "state": "",
            "vpc_id": balancer.get("VPCId", ""),
            "availability_zones": list(balancer.get("AvailabilityZones") or []),
            "security_groups": _group_labels(
                factory, region, list(balancer.get("SecurityGroups") or [])
            ),
            "instances": instance_ids,
            "listeners": [
                {
                    "listener": "classic",
                    "protocol": "",
                    "port": None,
                    "rules": [
                        {
                            "priority": "default",
                            "is_default": True,
                            "conditions": [],
                            "actions": [],
                            "targets": [
                                _describe_target(factory, region, "", "instance", item, None, "")
                                for item in instance_ids
                                if item
                            ],
                        }
                    ],
                }
            ],
        }
        found.append(frontend)
    return found


def _snapshot_listeners(factory: ClientFactory, frontend: dict[str, Any]) -> list[dict[str, Any]]:
    elbv2 = factory("elbv2", frontend["region"])
    listeners = _collect_token_pages(
        elbv2.describe_listeners,
        "Listeners",
        token_key="NextMarker",
        token_param="Marker",
        LoadBalancerArn=frontend["id"],
    )
    expanded: list[dict[str, Any]] = []
    for listener in listeners:
        notes: list[str] = []
        rules = _collect_token_pages(
            elbv2.describe_rules,
            "Rules",
            token_key="NextMarker",
            token_param="Marker",
            ListenerArn=listener["ListenerArn"],
        )
        stored_rules = []
        for rule in sorted(
            rules,
            key=lambda item: (
                item.get("IsDefault", False),
                int(item.get("Priority") or 0) if str(item.get("Priority", "")).isdigit() else 0,
            ),
        ):
            stored_rules.append(
                {
                    "priority": "default" if rule.get("IsDefault") else str(rule.get("Priority", "")),
                    "is_default": bool(rule.get("IsDefault")),
                    "conditions": list(rule.get("Conditions") or []),
                    "actions": list(rule.get("Actions") or []),
                    "targets": _targets_for_rule(elbv2, factory, frontend["region"], rule, notes),
                }
            )
        expanded.append(
            {
                "listener": f"{listener.get('Protocol', '')}:{listener.get('Port', '')}",
                "protocol": listener.get("Protocol", ""),
                "port": listener.get("Port"),
                "rules": stored_rules,
            }
        )
    return expanded


def _list_security_groups(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
) -> list[dict[str, Any]]:
    ec2 = factory("ec2", region)
    found: list[dict[str, Any]] = []
    for group in _paginate(ec2, "describe_security_groups", "SecurityGroups"):
        found.append(
            {
                "account_id": account_id,
                "account_label": target.label,
                "region": region,
                "group_id": group.get("GroupId", ""),
                "group_name": group.get("GroupName", ""),
                "vpc_id": group.get("VpcId", ""),
                "ingress": [_snapshot_sg_rule(rule) for rule in group.get("IpPermissions") or []],
                "egress": [_snapshot_sg_rule(rule) for rule in group.get("IpPermissionsEgress") or []],
            }
        )
    return found


def _snapshot_sg_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "protocol": str(rule.get("IpProtocol", "")),
        "from_port": rule.get("FromPort"),
        "to_port": rule.get("ToPort"),
        "ipv4_cidrs": [item.get("CidrIp") for item in rule.get("IpRanges") or [] if item.get("CidrIp")],
        "ipv6_cidrs": [item.get("CidrIpv6") for item in rule.get("Ipv6Ranges") or [] if item.get("CidrIpv6")],
        "referenced_group_ids": [
            item.get("GroupId") for item in rule.get("UserIdGroupPairs") or [] if item.get("GroupId")
        ],
    }


def _list_rds_endpoints(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
) -> list[dict[str, Any]]:
    rds = factory("rds", region)
    found: list[dict[str, Any]] = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for instance in page.get("DBInstances", []):
            address = ((instance.get("Endpoint") or {}).get("Address")) or ""
            if not address:
                continue
            found.append(
                {
                    "kind": "rds",
                    "role": "instance",
                    "account_id": account_id,
                    "account_label": target.label,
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
            shared = {
                "kind": "aurora",
                "account_id": account_id,
                "account_label": target.label,
                "region": region,
                "name": cluster.get("DBClusterIdentifier", ""),
                "engine": cluster.get("Engine", ""),
                "engine_version": cluster.get("EngineVersion", ""),
                "port": cluster.get("Port"),
                "status": cluster.get("Status", ""),
                "vpc_id": "",
                "security_groups": _rds_groups(factory, region, cluster.get("VpcSecurityGroups")),
            }
            writer = cluster.get("Endpoint", "")
            reader = cluster.get("ReaderEndpoint", "")
            if writer:
                found.append({**shared, "role": "cluster", "endpoint": writer})
            if reader:
                found.append({**shared, "role": "reader", "endpoint": reader})
    return found


def _list_cache_endpoints(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
) -> list[dict[str, Any]]:
    client = factory("elasticache", region)
    found: list[dict[str, Any]] = []
    for page in client.get_paginator("describe_replication_groups").paginate():
        for group in page.get("ReplicationGroups", []):
            member_id = next(iter(group.get("MemberClusters") or []), "")
            member = {}
            if member_id:
                try:
                    clusters = client.describe_cache_clusters(CacheClusterId=member_id).get("CacheClusters", [])
                    member = clusters[0] if clusters else {}
                except (BotoCoreError, ClientError):
                    member = {}
            shared = {
                "kind": "elasticache",
                "account_id": account_id,
                "account_label": target.label,
                "region": region,
                "name": group.get("ReplicationGroupId", ""),
                "engine": member.get("Engine") or "redis",
                "engine_version": member.get("EngineVersion", ""),
                "status": group.get("Status", ""),
                "vpc_id": "",
                "security_groups": _cache_groups(factory, region, member.get("SecurityGroups")),
            }
            configuration = group.get("ConfigurationEndpoint") or {}
            if configuration.get("Address"):
                found.append(
                    {
                        **shared,
                        "role": "configuration",
                        "port": configuration.get("Port"),
                        "endpoint": configuration.get("Address"),
                    }
                )
            for node_group in group.get("NodeGroups") or []:
                primary = node_group.get("PrimaryEndpoint") or {}
                reader = node_group.get("ReaderEndpoint") or {}
                if primary.get("Address"):
                    found.append(
                        {
                            **shared,
                            "role": "primary",
                            "port": primary.get("Port"),
                            "endpoint": primary.get("Address"),
                        }
                    )
                if reader.get("Address"):
                    found.append(
                        {
                            **shared,
                            "role": "reader",
                            "port": reader.get("Port"),
                            "endpoint": reader.get("Address"),
                        }
                    )
                for member_node in node_group.get("NodeGroupMembers") or []:
                    read_endpoint = member_node.get("ReadEndpoint") or {}
                    if read_endpoint.get("Address"):
                        found.append(
                            {
                                **shared,
                                "role": "node",
                                "port": read_endpoint.get("Port"),
                                "endpoint": read_endpoint.get("Address"),
                            }
                        )

    for page in client.get_paginator("describe_cache_clusters").paginate(ShowCacheNodeInfo=True):
        for cluster in page.get("CacheClusters", []):
            shared = {
                "kind": "elasticache",
                "account_id": account_id,
                "account_label": target.label,
                "region": region,
                "name": cluster.get("CacheClusterId", ""),
                "engine": cluster.get("Engine", ""),
                "engine_version": cluster.get("EngineVersion", ""),
                "status": cluster.get("CacheClusterStatus", ""),
                "vpc_id": "",
                "security_groups": _cache_groups(factory, region, cluster.get("SecurityGroups")),
            }
            configuration = cluster.get("ConfigurationEndpoint") or {}
            if configuration.get("Address"):
                found.append(
                    {
                        **shared,
                        "role": "configuration",
                        "port": configuration.get("Port"),
                        "endpoint": configuration.get("Address"),
                    }
                )
            for node in cluster.get("CacheNodes") or []:
                node_endpoint = node.get("Endpoint") or {}
                if node_endpoint.get("Address"):
                    found.append(
                        {
                            **shared,
                            "role": "node",
                            "port": node_endpoint.get("Port"),
                            "endpoint": node_endpoint.get("Address"),
                        }
                    )
    return _dedupe_endpoints(found)


def _dedupe_endpoints(matches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    chosen: dict[tuple[str, str, str], dict[str, Any]] = {}
    for item in matches:
        key = (item["account_id"], item["region"], item["endpoint"] + item["role"])
        existing = chosen.get(key)
        if existing is None or (not existing.get("security_groups") and item.get("security_groups")):
            chosen[key] = item
    return list(chosen.values())


def _unique_names(values: list[str]) -> list[str]:
    names: list[str] = []
    for value in values:
        name = normalize_dns(value)
        if name and name not in names:
            names.append(name)
    return names
