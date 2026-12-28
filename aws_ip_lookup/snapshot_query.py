from __future__ import annotations

import ipaddress
from typing import Any

from aws_ip_lookup.aws_scan import search_inventory
from aws_ip_lookup.dns_lookup import parse_elb_dns_input
from aws_ip_lookup.dnsresolve import DnsResult, Resolver, resolve_dns
from aws_ip_lookup.elb_match import select_listener_rules
from aws_ip_lookup.endpoint_input import parse_endpoint
from aws_ip_lookup.frontends import (
    _summarize_rule,
    canonical_elb_dns,
    dns_names_of,
    parse_elb_description,
)
from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.models import ScanIssue
from aws_ip_lookup.sg_audit import SecurityGroupFinding, _audit_group
from aws_ip_lookup.snapshot import Snapshot, snapshot_inventory
from aws_ip_lookup.trace import _follow_names, _visible_ip_matches
from aws_ip_lookup.url_input import parse_url_target
from aws_ip_lookup.who_allows import _group_ids, _rules_for_group, classify_subject

LB_KINDS = {"application", "network", "gateway", "classic"}
SNAPSHOT_ONLY_KEYS = {"listeners", "match_names", "dualstack_dns_name"}


def filter_snapshot(
    snapshot: Snapshot,
    profiles: list[str] | None = None,
    accounts: list[str] | None = None,
    regions: list[str] | None = None,
) -> Snapshot:
    allowed_ids = _allowed_account_ids(snapshot, profiles, accounts)
    return Snapshot(
        generated_at=snapshot.generated_at,
        accounts=[
            dict(account)
            for account in snapshot.accounts
            if _account_allowed(account, allowed_ids, profiles, accounts)
        ],
        scanned=[
            dict(item)
            for item in snapshot.scanned
            if _account_allowed(item, allowed_ids, profiles, accounts) and _region_allowed(item.get("region", ""), regions)
        ],
        issues=[
            issue
            for issue in snapshot.issues
            if _issue_allowed(issue, snapshot, allowed_ids, profiles, accounts, regions)
        ],
        ips=[
            record
            for record in snapshot.ips
            if _account_allowed(record, allowed_ids, profiles, accounts) and _region_allowed(record.region, regions)
        ],
        instances=[
            item
            for item in snapshot.instances
            if _account_allowed(item, allowed_ids, profiles, accounts) and _region_allowed(item.get("region", ""), regions)
        ],
        load_balancers=[
            item
            for item in snapshot.load_balancers
            if _account_allowed(item, allowed_ids, profiles, accounts) and _region_allowed(item.get("region", ""), regions)
        ],
        frontends=[
            item
            for item in snapshot.frontends
            if _account_allowed(item, allowed_ids, profiles, accounts)
            and _region_allowed(item.get("region", ""), regions, allow_global=True)
        ],
        security_groups=[
            item
            for item in snapshot.security_groups
            if _account_allowed(item, allowed_ids, profiles, accounts) and _region_allowed(item.get("region", ""), regions)
        ],
        endpoints=[
            item
            for item in snapshot.endpoints
            if _account_allowed(item, allowed_ids, profiles, accounts) and _region_allowed(item.get("region", ""), regions)
        ],
    )


def lookup_elb_from_snapshot(raw: str, snapshot: Snapshot, resolver: Resolver | None = None) -> dict[str, Any]:
    dns_name = parse_elb_dns_input(raw)
    dns = resolve_dns(dns_name, resolver=resolver)
    expanded: list[dict[str, Any]] = []
    for balancer in snapshot.load_balancers:
        if canonical_elb_dns(balancer.get("dns_name", "")) != dns_name:
            continue
        item = _public_resource(balancer)
        item["backend"] = _expand_all_listeners(balancer)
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
        "issues": [issue.to_dict() for issue in _unique_issues(snapshot.issues)],
    }


def trace_from_snapshot(raw_url: str, snapshot: Snapshot, resolver: Resolver | None = None) -> dict[str, Any]:
    url = parse_url_target(raw_url)
    dns = DnsResult(host=url.host, chain=[url.host], ipv4=[url.host] if url.is_ip and ":" not in url.host else [])
    if url.is_ip and ":" in url.host:
        dns.ipv6 = [url.host]
    elif not url.is_ip:
        dns = resolve_dns(url.host, resolver=resolver)

    names = list(dns.names)
    if url.is_ip:
        frontends: list[dict[str, Any]] = []
    else:
        frontends = _find_snapshot_frontends(snapshot, names)

    follow_names = _follow_names(frontends)
    if follow_names:
        extra = _find_snapshot_frontends(snapshot, follow_names)
        known = {(item.get("account_label"), item.get("region"), item.get("id")) for item in frontends}
        for item in extra:
            key = (item.get("account_label"), item.get("region"), item.get("id"))
            if key not in known:
                item["matched_by"] = "入口资源的源站或端点"
                frontends.append(item)
                known.add(key)
        names.extend(follow_names)

    ip_matches = []
    if not frontends:
        inventory = snapshot_inventory(snapshot)
        for ip in dns.ips:
            ip_matches.extend(search_inventory(inventory, parse_query(ip)))

    expanded: list[dict[str, Any]] = []
    seen_lbs: set[tuple[str, str, str]] = set()
    for frontend in frontends:
        item = _public_resource(frontend)
        if frontend.get("kind") in LB_KINDS:
            item["backend"] = _expand_load_balancer(frontend, url.host, url.path, url.port)
            seen_lbs.add((frontend.get("account_label", ""), frontend.get("region", ""), frontend.get("name", "")))
        if frontend.get("matched_by"):
            item["matched_by"] = frontend["matched_by"]
        expanded.append(item)

    for record in ip_matches:
        parsed = parse_elb_description(record.description)
        if not parsed:
            continue
        key = (record.account_label, record.region, parsed["name"])
        if key in seen_lbs:
            continue
        balancer = _find_load_balancer(snapshot, record.account_label, record.region, parsed["name"], parsed["kind"])
        if not balancer:
            continue
        item = _recovered_resource(balancer)
        item["account_id"] = record.account_id
        item["account_label"] = record.account_label
        item["backend"] = _expand_load_balancer(balancer, url.host, url.path, url.port)
        item["matched_by"] = f"解析 IP {record.ip}"
        expanded.append(item)
        seen_lbs.add(key)

    visible_matches = _visible_ip_matches(ip_matches, expanded)
    return {
        "url": {
            "raw": url.raw,
            "display": url.display,
            "host": url.host,
            "port": url.port,
            "path": url.path,
            "scheme": url.scheme,
            "is_ip": url.is_ip,
        },
        "dns": {
            "chain": dns.chain,
            "ipv4": dns.ipv4,
            "ipv6": dns.ipv6,
            "error": dns.error,
        },
        "frontends": expanded,
        "ip_matches": [record.to_dict() for record in visible_matches],
        "issues": [issue.to_dict() for issue in _unique_issues(snapshot.issues)],
    }


def _allowed_account_ids(
    snapshot: Snapshot,
    profiles: list[str] | None,
    accounts: list[str] | None,
) -> set[str] | None:
    if not profiles and not accounts:
        return None
    allowed: set[str] = set()
    for account in snapshot.accounts:
        if _account_record_matches(account, profiles, accounts):
            account_id = str(account.get("account_id", ""))
            if account_id:
                allowed.add(account_id)
    return allowed


def _account_record_matches(
    account: dict[str, Any],
    profiles: list[str] | None,
    accounts: list[str] | None,
) -> bool:
    if accounts and str(account.get("account_id", "")) not in accounts:
        return False
    if profiles and account.get("account_label") not in profiles and account.get("profile") not in profiles:
        return False
    return True


def _item_account_id(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("account_id", ""))
    return str(getattr(item, "account_id", ""))


def _item_account_label(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("account_label", ""))
    return str(getattr(item, "account_label", ""))


def _item_profile(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("profile", ""))
    return str(getattr(item, "profile", ""))


def _account_allowed(
    item: Any,
    allowed_ids: set[str] | None,
    profiles: list[str] | None,
    accounts: list[str] | None,
) -> bool:
    if allowed_ids is None:
        return True
    account_id = _item_account_id(item)
    if account_id and account_id in allowed_ids:
        return True
    if accounts and account_id and account_id not in accounts:
        return False
    if profiles and (_item_account_label(item) in profiles or _item_profile(item) in profiles):
        return True
    return False


def _region_allowed(region: str, regions: list[str] | None, *, allow_global: bool = False) -> bool:
    if not regions:
        return True
    if allow_global and region == "global":
        return True
    if region == "-":
        return True
    return region in regions


def _issue_allowed(
    issue: ScanIssue,
    snapshot: Snapshot,
    allowed_ids: set[str] | None,
    profiles: list[str] | None,
    accounts: list[str] | None,
    regions: list[str] | None,
) -> bool:
    if not _account_allowed(issue, allowed_ids, profiles, accounts):
        if allowed_ids is None:
            return True
        labels = {
            account.get("account_label")
            for account in snapshot.accounts
            if str(account.get("account_id", "")) in allowed_ids
        }
        if issue.account_label not in labels:
            return False
    return _region_allowed(issue.region, regions, allow_global=True)


def _public_resource(item: dict[str, Any]) -> dict[str, Any]:
    data = {key: value for key, value in item.items() if key not in SNAPSHOT_ONLY_KEYS}
    if data.get("kind") != "classic":
        data.pop("instances", None)
    data.pop("matched_by", None)
    return data


def _recovered_resource(item: dict[str, Any]) -> dict[str, Any]:
    recovered = {
        "kind": item.get("kind", ""),
        "region": item.get("region", ""),
        "id": item.get("id", ""),
        "name": item.get("name", ""),
        "dns_name": item.get("dns_name", ""),
        "scheme": item.get("scheme", ""),
        "vpc_id": item.get("vpc_id", ""),
        "security_groups": list(item.get("security_groups") or []),
    }
    if item.get("kind") == "classic":
        recovered["instances"] = list(item.get("instances") or [])
    return recovered


def _resource_names(item: dict[str, Any]) -> set[str]:
    values: list[str] = []
    values.extend(str(name) for name in item.get("match_names") or [] if name)
    values.extend(str(name) for name in item.get("aliases") or [] if name)
    for key in ("name", "dns_name", "dualstack_dns_name"):
        if item.get(key):
            values.append(str(item[key]))
    names = dns_names_of(values)
    dns_name = canonical_elb_dns(str(item.get("dns_name", "")))
    if dns_name:
        names.add(dns_name)
        names.add(f"dualstack.{dns_name}")
    return names


def _find_snapshot_frontends(snapshot: Snapshot, names: list[str]) -> list[dict[str, Any]]:
    wanted = dns_names_of(names)
    found: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in [*snapshot.frontends, *snapshot.load_balancers]:
        if not wanted.intersection(_resource_names(item)):
            continue
        key = (str(item.get("account_label", "")), str(item.get("region", "")), str(item.get("id", "")))
        if key in seen:
            continue
        seen.add(key)
        found.append(dict(item))
    return found


def _find_load_balancer(
    snapshot: Snapshot,
    account_label: str,
    region: str,
    name: str,
    kind: str,
) -> dict[str, Any] | None:
    wanted_kind = {"app": "application", "net": "network"}.get(kind, kind)
    for balancer in snapshot.load_balancers:
        if balancer.get("account_label") != account_label:
            continue
        if balancer.get("region") != region:
            continue
        if balancer.get("name") != name:
            continue
        if wanted_kind and balancer.get("kind") != wanted_kind:
            continue
        return balancer
    return None


def _aws_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "Priority": "default" if rule.get("is_default") else str(rule.get("priority", "")),
        "IsDefault": bool(rule.get("is_default")),
        "Conditions": list(rule.get("conditions") or []),
        "Actions": list(rule.get("actions") or []),
    }


def _notes_from_actions(actions: list[dict[str, Any]]) -> list[str]:
    notes: list[str] = []
    for action in actions:
        action_type = action.get("Type")
        if action_type == "redirect":
            redirect = action.get("RedirectConfig") or {}
            notes.append(
                "命中重定向: "
                f"{redirect.get('Protocol', '')}://{redirect.get('Host', '')}:{redirect.get('Port', '')}{redirect.get('Path', '')}"
            )
        elif action_type == "fixed-response":
            fixed = action.get("FixedResponseConfig") or {}
            notes.append(f"命中固定响应: HTTP {fixed.get('StatusCode', '')}")
    return notes


def _listener_port(listener: dict[str, Any]) -> int | None:
    port = listener.get("port")
    if isinstance(port, int):
        return port
    label = str(listener.get("listener", ""))
    if ":" in label:
        tail = label.rsplit(":", 1)[1]
        if tail.isdigit():
            return int(tail)
    return None


def _classic_targets(balancer: dict[str, Any]) -> list[dict[str, Any]]:
    listeners = balancer.get("listeners") or []
    if listeners:
        rules = listeners[0].get("rules") or []
        if rules:
            return list(rules[0].get("targets") or [])
        return list(listeners[0].get("targets") or [])
    return []


def _expand_all_listeners(balancer: dict[str, Any]) -> dict[str, Any]:
    if balancer.get("kind") == "classic":
        return {
            "listeners": [
                {
                    "listener": "classic",
                    "targets": _classic_targets(balancer),
                    "notes": ["经典负载均衡器按已注册实例列出"],
                }
            ]
        }

    expanded = []
    for listener in balancer.get("listeners") or []:
        notes: list[str] = []
        rule_summaries = []
        for rule in listener.get("rules") or []:
            summary = _summarize_rule(_aws_rule(rule))
            summary["targets"] = list(rule.get("targets") or [])
            notes.extend(_notes_from_actions(list(rule.get("actions") or [])))
            rule_summaries.append(summary)
        expanded.append(
            {
                "listener": listener.get("listener")
                or f"{listener.get('protocol', '')}:{listener.get('port', '')}",
                "rules": rule_summaries,
                "notes": notes,
            }
        )
    return {"listeners": expanded}


def _expand_load_balancer(balancer: dict[str, Any], host: str, path: str, port: int) -> dict[str, Any]:
    if balancer.get("kind") == "classic":
        return {
            "listener": f"classic:{port}",
            "targets": _classic_targets(balancer),
            "notes": ["经典负载均衡器按已注册实例列出，不区分 URL 路径"],
        }

    listeners = list(balancer.get("listeners") or [])
    listener = next((item for item in listeners if _listener_port(item) == port), None)
    note = ""
    if listener is None and listeners:
        listener = listeners[0]
        note = f"没有找到端口 {port} 的监听器，改为展示端口 {_listener_port(listener)} 的规则"
    if listener is None:
        return {"listener": "", "targets": [], "notes": ["这个负载均衡器没有监听器"]}

    notes = [note] if note else []
    stored_rules = list(listener.get("rules") or [])
    aws_rules = [_aws_rule(rule) for rule in stored_rules]
    targets_by_id = {id(aws_rule): stored.get("targets") or [] for aws_rule, stored in zip(aws_rules, stored_rules)}
    if balancer.get("kind") == "application":
        choice = select_listener_rules(aws_rules, host, path)
    else:
        default = next((rule for rule in aws_rules if rule.get("IsDefault")), aws_rules[0] if aws_rules else None)
        choice = {"selected": default, "possible": [], "used_default": True}
        notes.append("网络负载均衡器按监听端口转发，不根据 URL 路径分流")

    selected_rules = [choice["selected"]] if choice["selected"] else choice["possible"]
    rule_summaries: list[dict[str, Any]] = []
    for rule in selected_rules:
        if not rule:
            continue
        summary = _summarize_rule(rule)
        summary["targets"] = list(targets_by_id.get(id(rule), []))
        notes.extend(_notes_from_actions(list(rule.get("Actions") or [])))
        rule_summaries.append(summary)

    listener_label = listener.get("listener") or f"{listener.get('protocol', '')}:{listener.get('port', '')}"
    return {
        "listener": listener_label,
        "rules": rule_summaries,
        "used_default": choice["used_default"],
        "uncertain": bool(choice["possible"]),
        "notes": notes,
    }


def who_allows_from_snapshot(subject: str, snapshot: Snapshot, resolver: Resolver | None = None) -> dict[str, Any]:
    kind = classify_subject(subject)
    inventory = snapshot_inventory(snapshot)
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
        traced = lookup_elb_from_snapshot(subject, snapshot, resolver=resolver)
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

    return {
        "subject": subject,
        "kind": kind,
        "resources": resources,
        "ips": sorted(ips),
        "security_groups": sorted(group_ids),
        "rules": _rules_from_snapshot(snapshot, ips, group_ids),
        "issues": [issue.to_dict() for issue in _unique_issues(snapshot.issues)],
    }


def audit_security_groups_from_snapshot(snapshot: Snapshot, ip_snapshot: Snapshot) -> list[SecurityGroupFinding]:
    inventory = snapshot_inventory(ip_snapshot)
    findings: list[SecurityGroupFinding] = []
    for group in snapshot.security_groups:
        findings.extend(
            _audit_group(
                _aws_security_group(group),
                inventory,
                account_label=str(group.get("account_label", "")),
                account_id=str(group.get("account_id", "")),
                region=str(group.get("region", "")),
            )
        )
    return findings


def _rules_from_snapshot(snapshot: Snapshot, ips: set[str], group_ids: set[str]) -> list[dict[str, Any]]:
    parsed_ips = []
    for ip in ips:
        try:
            parsed_ips.append(ipaddress.ip_address(ip))
        except ValueError:
            continue
    rules: list[dict[str, Any]] = []
    for group in snapshot.security_groups:
        rules.extend(
            _rules_for_group(
                _aws_security_group(group),
                parsed_ips,
                group_ids,
                account_id=str(group.get("account_id", "")),
                account_label=str(group.get("account_label", "")),
                region=str(group.get("region", "")),
            )
        )
    return rules


def _aws_security_group(group: dict[str, Any]) -> dict[str, Any]:
    return {
        "GroupId": group.get("group_id", ""),
        "GroupName": group.get("group_name", ""),
        "IpPermissions": [_aws_permission(rule) for rule in group.get("ingress") or []],
        "IpPermissionsEgress": [_aws_permission(rule) for rule in group.get("egress") or []],
    }


def _aws_permission(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "IpProtocol": str(rule.get("protocol", "")),
        "FromPort": rule.get("from_port"),
        "ToPort": rule.get("to_port"),
        "IpRanges": [{"CidrIp": cidr} for cidr in rule.get("ipv4_cidrs") or [] if cidr],
        "Ipv6Ranges": [{"CidrIpv6": cidr} for cidr in rule.get("ipv6_cidrs") or [] if cidr],
        "UserIdGroupPairs": [
            {"GroupId": group_id} for group_id in rule.get("referenced_group_ids") or [] if group_id
        ],
    }


def lookup_instance_from_snapshot(instance_id: str, profile: str, region: str, snapshot: Snapshot) -> dict[str, Any]:
    for item in snapshot.instances:
        if item.get("instance_id") != instance_id:
            continue
        if item.get("region") != region:
            continue
        if not _profile_matches(item, profile, snapshot):
            continue
        return {
            "account_id": item.get("account_id", ""),
            "profile": profile,
            "region": region,
            "instance_id": item.get("instance_id", instance_id),
            "name": item.get("name", ""),
            "state": item.get("state", ""),
            "instance_type": item.get("instance_type", ""),
            "private_ip": item.get("private_ip", ""),
            "public_ip": item.get("public_ip", ""),
            "public_ip_kind": item.get("public_ip_kind", ""),
            "allocation_id": item.get("allocation_id", ""),
            "vpc_id": item.get("vpc_id", ""),
            "subnet_id": item.get("subnet_id", ""),
            "security_groups": list(item.get("security_groups") or []),
        }
    raise ValueError(f"在 profile {profile} 的区域 {region} 里没有找到实例 {instance_id}")


def sg_users_from_snapshot(group_name: str, profile: str, region: str, snapshot: Snapshot) -> dict[str, Any]:
    groups = []
    account_id = _account_id_for_profile(snapshot, profile)
    for group in snapshot.security_groups:
        if group.get("group_name") != group_name:
            continue
        if group.get("region") != region:
            continue
        if not _profile_matches(group, profile, snapshot):
            continue
        account_id = str(group.get("account_id") or account_id)
        group_id = str(group.get("group_id", ""))
        groups.append(
            {
                "group_id": group_id,
                "group_name": group.get("group_name", group_name),
                "vpc_id": group.get("vpc_id", ""),
                "instances": _snapshot_instances_using_group(snapshot, group_id, profile, region),
                "load_balancers": _snapshot_load_balancers_using_group(snapshot, group_id, profile, region),
            }
        )
    return {
        "account_id": account_id,
        "profile": profile,
        "region": region,
        "group_name": group_name,
        "groups": groups,
    }


def lookup_endpoint_from_snapshot(raw: str, snapshot: Snapshot) -> dict[str, Any]:
    endpoint = parse_endpoint(raw)
    matches = []
    for item in snapshot.endpoints:
        if not _host_eq(str(item.get("endpoint", "")), endpoint.host):
            continue
        matches.append(
            {
                "kind": item.get("kind", ""),
                "role": item.get("role", ""),
                "account_id": item.get("account_id", ""),
                "account_label": item.get("account_label", ""),
                "region": item.get("region", ""),
                "name": item.get("name", ""),
                "engine": item.get("engine", ""),
                "engine_version": item.get("engine_version", ""),
                "port": item.get("port"),
                "endpoint": item.get("endpoint", ""),
                "status": item.get("status", ""),
                "vpc_id": item.get("vpc_id", ""),
                "security_groups": list(item.get("security_groups") or []),
            }
        )
    return {
        "input": endpoint.raw,
        "host": endpoint.host,
        "port": endpoint.port,
        "matches": matches,
        "issues": [issue.to_dict() for issue in _unique_issues(snapshot.issues)],
    }


def _host_eq(left: str, right: str) -> bool:
    return left.rstrip(".").lower() == right.rstrip(".").lower()


def _profile_matches(item: dict[str, Any], profile: str, snapshot: Snapshot) -> bool:
    if item.get("profile") == profile or item.get("account_label") == profile:
        return True
    account_id = str(item.get("account_id", ""))
    if not account_id:
        return False
    for account in snapshot.accounts:
        if str(account.get("account_id", "")) != account_id:
            continue
        if account.get("profile") == profile or account.get("account_label") == profile:
            return True
    return False


def _account_id_for_profile(snapshot: Snapshot, profile: str) -> str:
    for account in snapshot.accounts:
        if account.get("profile") == profile or account.get("account_label") == profile:
            return str(account.get("account_id", ""))
    return ""


def _group_id_used(labels: list[Any] | None, group_id: str) -> bool:
    if not group_id:
        return False
    for label in labels or []:
        text = str(label)
        if text == group_id or text.startswith(f"{group_id} "):
            return True
    return False


def _snapshot_instances_using_group(
    snapshot: Snapshot,
    group_id: str,
    profile: str,
    region: str,
) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for item in snapshot.instances:
        if item.get("region") != region:
            continue
        if not _profile_matches(item, profile, snapshot):
            continue
        if not _group_id_used(item.get("security_groups"), group_id):
            continue
        found.append(
            {
                "instance_id": item.get("instance_id", ""),
                "name": item.get("name", ""),
                "state": item.get("state", ""),
                "instance_type": item.get("instance_type", ""),
                "private_ip": item.get("private_ip", ""),
            }
        )
    return found


def _snapshot_load_balancers_using_group(
    snapshot: Snapshot,
    group_id: str,
    profile: str,
    region: str,
) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for item in snapshot.load_balancers:
        if item.get("region") != region:
            continue
        if not _profile_matches(item, profile, snapshot):
            continue
        if not _group_id_used(item.get("security_groups"), group_id):
            continue
        found.append(
            {
                "name": item.get("name", ""),
                "kind": item.get("kind", ""),
                "dns_name": item.get("dns_name", ""),
            }
        )
    return found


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
