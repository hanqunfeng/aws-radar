from __future__ import annotations

import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable

from botocore.exceptions import BotoCoreError, ClientError

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    default_client_factory,
    list_enabled_regions,
    resolve_account_id,
)
from aws_ip_lookup.dnsresolve import normalize_dns
from aws_ip_lookup.elb_match import select_listener_rules
from aws_ip_lookup.models import ScanIssue

ELB_DESCRIPTION = re.compile(
    r"^ELB\s+(?:(?P<kind>app|net)/)?(?P<name>[^/]+)(?:/(?P<suffix>[0-9a-f]+))?$",
    re.IGNORECASE,
)
ELB_DNS = re.compile(
    r"^(?:.+\.)?(?:elb\.[a-z0-9-]+\.amazonaws\.com|[a-z0-9-]+\.elb\.amazonaws\.com)$"
)
AZ_PREFIX = re.compile(r"^[a-z]{2}(?:-[a-z0-9]+)+-\d[a-z]\.")


def canonical_elb_dns(value: str) -> str:
    name = normalize_dns(value)
    if name.startswith("dualstack."):
        name = name[len("dualstack.") :]
    if AZ_PREFIX.match(name):
        rest = name.split(".", 1)[1]
        if ELB_DNS.match(rest):
            name = rest
    return name


def looks_like_elb_dns(value: str) -> bool:
    return bool(ELB_DNS.match(canonical_elb_dns(value)))


def dns_names_of(values: list[str]) -> set[str]:
    names = set()
    for value in values:
        name = normalize_dns(value)
        names.add(name)
        names.add(canonical_elb_dns(name))
        if name.startswith("dualstack."):
            names.add(name[len("dualstack.") :])
    return names


def region_hints(names: list[str]) -> list[str]:
    hints: list[str] = []
    patterns = [
        re.compile(r"\.elb\.([a-z0-9-]+)\.amazonaws\.com$"),
        re.compile(r"\.([a-z0-9-]+)\.elb\.amazonaws\.com$"),
        re.compile(r"\.execute-api\.([a-z0-9-]+)\.amazonaws\.com$"),
    ]
    for name in names:
        host = normalize_dns(name)
        if host.startswith("dualstack."):
            host = host[len("dualstack.") :]
        for pattern in patterns:
            matched = pattern.search(host)
            if matched and matched.group(1) not in hints:
                hints.append(matched.group(1))
    return hints


def parse_elb_description(description: str) -> dict[str, str] | None:
    matched = ELB_DESCRIPTION.match(description.strip())
    if not matched:
        return None
    return {
        "kind": matched.group("kind") or "classic",
        "name": matched.group("name"),
    }


def _safe_call(issues: list[ScanIssue], label: str, region: str, action: Callable[[], Any]) -> Any:
    try:
        return action()
    except (BotoCoreError, ClientError) as exc:
        issues.append(ScanIssue(label, region, str(exc)))
        return None


def find_frontends(
    targets: list[AccountTarget],
    names: list[str],
    regions: list[str] | None,
    workers: int,
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None = None,
) -> tuple[list[dict[str, Any]], list[ScanIssue]]:
    wanted = dns_names_of(names)
    issues: list[ScanIssue] = []
    found: list[dict[str, Any]] = []
    hinted = region_hints(names)

    jobs: list[tuple[AccountTarget, ClientFactory, str, str]] = []
    for target in targets:
        try:
            factory = (client_factory_builder or default_client_factory)(target)
            account_id = target.account_id or resolve_account_id(factory)
            target_regions = regions or hinted or list_enabled_regions(factory)
        except (BotoCoreError, ClientError) as exc:
            issues.append(ScanIssue(target.label, "-", str(exc)))
            continue

        found.extend(_find_global_frontends(factory, target, account_id, wanted, issues))
        for region in target_regions:
            jobs.append((target, factory, account_id, region))

    def run(job: tuple[AccountTarget, ClientFactory, str, str]) -> list[dict[str, Any]]:
        target, factory, account_id, region = job
        print(f"查找入口 {target.label} / {region}", file=sys.stderr)
        local_issues: list[ScanIssue] = []
        matches = _find_regional_frontends(factory, target, account_id, region, wanted, local_issues)
        issues.extend(local_issues)
        return matches

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(run, job) for job in jobs]
        for future in as_completed(futures):
            found.extend(future.result())
    return found, issues


def _find_global_frontends(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    wanted: set[str],
    issues: list[ScanIssue],
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    cloudfront = _safe_call(issues, target.label, "global", lambda: factory("cloudfront", "us-east-1"))
    if cloudfront is not None:
        marker = None
        while True:
            kwargs = {"Marker": marker} if marker else {}
            page = _safe_call(
                issues,
                target.label,
                "global",
                lambda kwargs=kwargs: cloudfront.list_distributions(**kwargs),
            )
            if not page:
                break
            dist_list = page.get("DistributionList") or {}
            for item in dist_list.get("Items") or []:
                aliases = [normalize_dns(alias) for alias in (item.get("Aliases") or {}).get("Items") or []]
                domain = normalize_dns(item.get("DomainName", ""))
                if domain in wanted or wanted.intersection(aliases):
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
                        }
                    )
            if not dist_list.get("IsTruncated"):
                break
            marker = dist_list.get("NextMarker")

    ga = _safe_call(issues, target.label, "global", lambda: factory("globalaccelerator", "us-west-2"))
    if ga is not None:
        accelerators = _safe_call(issues, target.label, "global", lambda: ga.list_accelerators().get("Accelerators", []))
        for item in accelerators or []:
            dns_name = normalize_dns(item.get("DnsName", ""))
            dual = normalize_dns(item.get("DualStackDnsName", "") or "")
            if dns_name in wanted or (dual and dual in wanted):
                found.append(
                    {
                        "kind": "globalaccelerator",
                        "account_id": account_id,
                        "account_label": target.label,
                        "region": "global",
                        "id": item.get("AcceleratorArn", ""),
                        "name": item.get("Name", dns_name),
                        "dns_name": dns_name,
                        "endpoints": _accelerator_endpoints(ga, item.get("AcceleratorArn", ""), issues, target.label),
                    }
                )
    return found


def _accelerator_endpoints(
    client: Any,
    accelerator_arn: str,
    issues: list[ScanIssue],
    label: str,
) -> list[str]:
    endpoints: list[str] = []
    listeners = _safe_call(
        issues,
        label,
        "global",
        lambda: client.list_listeners(AcceleratorArn=accelerator_arn).get("Listeners", []),
    )
    for listener in listeners or []:
        groups = _safe_call(
            issues,
            label,
            "global",
            lambda listener=listener: client.list_endpoint_groups(ListenerArn=listener["ListenerArn"]).get(
                "EndpointGroups", []
            ),
        )
        for group in groups or []:
            for endpoint in group.get("EndpointDescriptions") or []:
                endpoint_id = endpoint.get("EndpointId", "")
                if endpoint_id:
                    endpoints.append(endpoint_id)
    return endpoints


def _find_regional_frontends(
    factory: ClientFactory,
    target: AccountTarget,
    account_id: str,
    region: str,
    wanted: set[str],
    issues: list[ScanIssue],
) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    elbv2 = _safe_call(issues, target.label, region, lambda: factory("elbv2", region))
    if elbv2 is not None:
        paginator = elbv2.get_paginator("describe_load_balancers")
        pages = _safe_call(issues, target.label, region, lambda: list(paginator.paginate()))
        for page in pages or []:
            for balancer in page.get("LoadBalancers", []):
                dns_name = canonical_elb_dns(balancer.get("DNSName", ""))
                if dns_name in wanted or f"dualstack.{dns_name}" in wanted:
                    found.append(
                        {
                            "kind": balancer.get("Type", "application"),
                            "account_id": account_id,
                            "account_label": target.label,
                            "region": region,
                            "id": balancer.get("LoadBalancerArn", ""),
                            "name": balancer.get("LoadBalancerName", ""),
                            "dns_name": dns_name,
                            "scheme": balancer.get("Scheme", ""),
                            "vpc_id": balancer.get("VpcId", ""),
                            "security_groups": _group_labels(
                                factory, region, list(balancer.get("SecurityGroups") or [])
                            ),
                        }
                    )

    elb = _safe_call(issues, target.label, region, lambda: factory("elb", region))
    if elb is not None:
        classic = _safe_call(
            issues,
            target.label,
            region,
            lambda: elb.describe_load_balancers().get("LoadBalancerDescriptions", []),
        )
        for balancer in classic or []:
            dns_name = canonical_elb_dns(balancer.get("DNSName", ""))
            if dns_name in wanted:
                found.append(
                    {
                        "kind": "classic",
                        "account_id": account_id,
                        "account_label": target.label,
                        "region": region,
                        "id": balancer.get("LoadBalancerName", ""),
                        "name": balancer.get("LoadBalancerName", ""),
                        "dns_name": dns_name,
                        "scheme": balancer.get("Scheme", ""),
                        "vpc_id": balancer.get("VPCId", ""),
                        "instances": [item.get("InstanceId", "") for item in balancer.get("Instances") or []],
                        "security_groups": _group_labels(
                            factory, region, list(balancer.get("SecurityGroups") or [])
                        ),
                    }
                )

    for service, api_kind in (("apigateway", "apigateway"), ("apigatewayv2", "apigatewayv2")):
        client = _safe_call(issues, target.label, region, lambda service=service: factory(service, region))
        if client is None:
            continue
        domains = _safe_call(issues, target.label, region, lambda client=client: _api_domains(client, service))
        for domain in domains or []:
            candidates = {
                normalize_dns(domain.get("domain", "")),
                normalize_dns(domain.get("regional", "")),
                normalize_dns(domain.get("cloudfront", "")),
            }
            candidates.discard("")
            if wanted.intersection(candidates):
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
                    }
                )
    return found


def _api_domains(client: Any, service: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if service == "apigateway":
        payload = client.get_domain_names()
        for item in payload.get("items") or []:
            results.append(
                {
                    "domain": item.get("domainName", ""),
                    "regional": item.get("regionalDomainName", ""),
                    "cloudfront": item.get("distributionDomainName", ""),
                    "apis": [],
                }
            )
        return results

    payload = client.get_domain_names()
    for item in payload.get("Items") or []:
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


def expand_load_balancer(
    factory: ClientFactory,
    frontend: dict[str, Any],
    host: str,
    path: str,
    port: int,
) -> dict[str, Any]:
    if frontend["kind"] == "classic":
        return {
            "listener": f"classic:{port}",
            "selected_targets": [
                _describe_target(factory, frontend["region"], "", "instance", item, None, "")
                for item in frontend.get("instances") or []
            ],
            "notes": ["经典负载均衡器按已注册实例列出，不区分 URL 路径"],
        }

    elbv2 = factory("elbv2", frontend["region"])
    listeners = elbv2.describe_listeners(LoadBalancerArn=frontend["id"]).get("Listeners", [])
    listener = next((item for item in listeners if item.get("Port") == port), None)
    if listener is None and listeners:
        listener = listeners[0]
        note = f"没有找到端口 {port} 的监听器，改为展示端口 {listener.get('Port')} 的规则"
    else:
        note = ""
    if listener is None:
        return {"listener": "", "selected_targets": [], "notes": ["这个负载均衡器没有监听器"]}

    notes = [note] if note else []
    rules = elbv2.describe_rules(ListenerArn=listener["ListenerArn"]).get("Rules", [])
    if frontend["kind"] == "application":
        choice = select_listener_rules(rules, host, path)
    else:
        default = next((rule for rule in rules if rule.get("IsDefault")), rules[0] if rules else None)
        choice = {"selected": default, "possible": [], "used_default": True}
        notes.append("网络负载均衡器按监听端口转发，不根据 URL 路径分流")

    selected_rules = [choice["selected"]] if choice["selected"] else choice["possible"]
    targets: list[dict[str, Any]] = []
    rule_summaries: list[dict[str, Any]] = []
    for rule in selected_rules:
        if not rule:
            continue
        summary = _summarize_rule(rule)
        rule_summaries.append(summary)
        for action in rule.get("Actions") or []:
            targets.extend(_targets_from_action(elbv2, factory, frontend["region"], action, notes))

    return {
        "listener": f"{listener.get('Protocol', '')}:{listener.get('Port', '')}",
        "rules": rule_summaries,
        "used_default": choice["used_default"],
        "uncertain": bool(choice["possible"]),
        "selected_targets": targets,
        "notes": notes,
    }


def _summarize_rule(rule: dict[str, Any]) -> dict[str, Any]:
    conditions = []
    for condition in rule.get("Conditions") or []:
        conditions.append(condition.get("Field", ""))
    actions = []
    for action in rule.get("Actions") or []:
        actions.append(action.get("Type", ""))
    return {
        "priority": "default" if rule.get("IsDefault") else str(rule.get("Priority", "")),
        "conditions": conditions,
        "actions": actions,
    }


def _targets_from_action(
    elbv2: Any,
    factory: ClientFactory,
    region: str,
    action: dict[str, Any],
    notes: list[str],
) -> list[dict[str, Any]]:
    action_type = action.get("Type")
    if action_type == "redirect":
        redirect = action.get("RedirectConfig") or {}
        notes.append(
            "命中重定向: "
            f"{redirect.get('Protocol', '')}://{redirect.get('Host', '')}:{redirect.get('Port', '')}{redirect.get('Path', '')}"
        )
        return []
    if action_type == "fixed-response":
        fixed = action.get("FixedResponseConfig") or {}
        notes.append(f"命中固定响应: HTTP {fixed.get('StatusCode', '')}")
        return []
    if action_type != "forward":
        return []

    group_arns: list[str] = []
    if action.get("TargetGroupArn"):
        group_arns.append(action["TargetGroupArn"])
    for group in (action.get("ForwardConfig") or {}).get("TargetGroups") or []:
        if group.get("TargetGroupArn"):
            group_arns.append(group["TargetGroupArn"])

    targets: list[dict[str, Any]] = []
    for arn in group_arns:
        groups = elbv2.describe_target_groups(TargetGroupArns=[arn]).get("TargetGroups", [])
        group = groups[0] if groups else {}
        health = elbv2.describe_target_health(TargetGroupArn=arn).get("TargetHealthDescriptions", [])
        for item in health:
            target = item.get("Target") or {}
            targets.append(
                _describe_target(
                    factory,
                    region,
                    group.get("TargetGroupName", arn),
                    group.get("TargetType", ""),
                    target.get("Id", ""),
                    target.get("Port"),
                    (item.get("TargetHealth") or {}).get("State", ""),
                )
            )
    return targets


def _describe_target(
    factory: ClientFactory,
    region: str,
    group_name: str,
    target_type: str,
    target_id: str,
    port: int | None,
    health: str,
) -> dict[str, Any]:
    detail = {
        "target_group": group_name,
        "type": target_type or "unknown",
        "id": target_id,
        "port": port,
        "health": health,
        "name": "",
        "private_ip": "",
        "security_groups": [],
    }
    if target_type == "instance" and target_id:
        try:
            reservations = factory("ec2", region).describe_instances(InstanceIds=[target_id]).get("Reservations", [])
            instance = reservations[0]["Instances"][0]
            detail["private_ip"] = instance.get("PrivateIpAddress", "")
            detail["security_groups"] = [
                f"{group.get('GroupId', '')} ({group.get('GroupName', '')})".strip()
                for group in instance.get("SecurityGroups") or []
                if group.get("GroupId")
            ]
            for tag in instance.get("Tags") or []:
                if tag.get("Key") == "Name":
                    detail["name"] = tag.get("Value", "")
        except (BotoCoreError, ClientError, IndexError, KeyError):
            pass
    elif target_type == "ip" and target_id:
        detail["private_ip"] = target_id
        detail["security_groups"] = _groups_for_private_ip(factory, region, target_id)
    return detail


def _group_labels(factory: ClientFactory, region: str, group_ids: list[str]) -> list[str]:
    ids = [item for item in group_ids if item]
    if not ids:
        return []
    try:
        groups = factory("ec2", region).describe_security_groups(GroupIds=ids).get("SecurityGroups", [])
    except (BotoCoreError, ClientError):
        return ids
    names = {item.get("GroupId", ""): item.get("GroupName", "") for item in groups}
    return [f"{group_id} ({names[group_id]})" if names.get(group_id) else group_id for group_id in ids]


def _groups_for_private_ip(factory: ClientFactory, region: str, private_ip: str) -> list[str]:
    try:
        interfaces = factory("ec2", region).describe_network_interfaces(
            Filters=[{"Name": "addresses.private-ip-address", "Values": [private_ip]}]
        ).get("NetworkInterfaces", [])
    except (BotoCoreError, ClientError):
        return []
    labels: list[str] = []
    for interface in interfaces:
        for group in interface.get("Groups") or []:
            label = f"{group.get('GroupId', '')} ({group.get('GroupName', '')})".strip()
            if group.get("GroupId") and label not in labels:
                labels.append(label)
    return labels


def expand_all_listeners(factory: ClientFactory, frontend: dict[str, Any]) -> dict[str, Any]:
    if frontend["kind"] == "classic":
        return {
            "listeners": [
                {
                    "listener": "classic",
                    "selected_targets": [
                        _describe_target(factory, frontend["region"], "", "instance", item, None, "")
                        for item in frontend.get("instances") or []
                    ],
                    "notes": ["经典负载均衡器按已注册实例列出"],
                }
            ]
        }

    elbv2 = factory("elbv2", frontend["region"])
    listeners = elbv2.describe_listeners(LoadBalancerArn=frontend["id"]).get("Listeners", [])
    expanded = []
    for listener in listeners:
        notes: list[str] = []
        rules = elbv2.describe_rules(ListenerArn=listener["ListenerArn"]).get("Rules", [])
        targets: list[dict[str, Any]] = []
        seen: set[tuple[str, str, int | None]] = set()
        rule_summaries = []
        for rule in sorted(rules, key=lambda item: (item.get("IsDefault", False), int(item.get("Priority") or 0) if str(item.get("Priority", "")).isdigit() else 0)):
            rule_summaries.append(_summarize_rule(rule))
            for action in rule.get("Actions") or []:
                for target in _targets_from_action(elbv2, factory, frontend["region"], action, notes):
                    key = (target.get("target_group", ""), target.get("id", ""), target.get("port"))
                    if key in seen:
                        continue
                    seen.add(key)
                    targets.append(target)
        expanded.append(
            {
                "listener": f"{listener.get('Protocol', '')}:{listener.get('Port', '')}",
                "rules": rule_summaries,
                "selected_targets": targets,
                "notes": notes,
            }
        )
    return {"listeners": expanded}


def find_load_balancer_by_name(
    factory: ClientFactory,
    region: str,
    name: str,
    kind: str,
) -> dict[str, Any] | None:
    if kind == "classic":
        classic = factory("elb", region).describe_load_balancers(LoadBalancerNames=[name])
        items = classic.get("LoadBalancerDescriptions") or []
        if not items:
            return None
        balancer = items[0]
        return {
            "kind": "classic",
            "region": region,
            "id": balancer.get("LoadBalancerName", ""),
            "name": balancer.get("LoadBalancerName", ""),
            "dns_name": normalize_dns(balancer.get("DNSName", "")),
            "scheme": balancer.get("Scheme", ""),
            "vpc_id": balancer.get("VPCId", ""),
            "instances": [item.get("InstanceId", "") for item in balancer.get("Instances") or []],
            "security_groups": _group_labels(factory, region, list(balancer.get("SecurityGroups") or [])),
        }

    elbv2 = factory("elbv2", region)
    items = elbv2.describe_load_balancers(Names=[name]).get("LoadBalancers") or []
    if not items:
        return None
    balancer = items[0]
    return {
        "kind": balancer.get("Type", kind),
        "region": region,
        "id": balancer.get("LoadBalancerArn", ""),
        "name": balancer.get("LoadBalancerName", ""),
        "dns_name": normalize_dns(balancer.get("DNSName", "")),
        "scheme": balancer.get("Scheme", ""),
        "vpc_id": balancer.get("VpcId", ""),
        "security_groups": _group_labels(factory, region, list(balancer.get("SecurityGroups") or [])),
    }
