from __future__ import annotations

from typing import Any, Callable

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    default_client_factory,
)
from aws_ip_lookup.dnsresolve import DnsResult, Resolver, resolve_dns
from aws_ip_lookup.frontends import (
    expand_load_balancer,
    find_frontends,
    find_load_balancer_by_name,
    parse_elb_description,
)
from aws_ip_lookup.ip_lookup import lookup_ip
from aws_ip_lookup.models import IpRecord, ScanIssue
from aws_ip_lookup.url_input import UrlTarget, parse_url_target


def trace_url(
    raw_url: str,
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    workers: int = 12,
    resolver: Resolver | None = None,
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None = None,
) -> dict[str, Any]:
    url = parse_url_target(raw_url)
    dns = DnsResult(host=url.host, chain=[url.host], ipv4=[url.host] if url.is_ip and ":" not in url.host else [])
    if url.is_ip and ":" in url.host:
        dns.ipv6 = [url.host]
    elif not url.is_ip:
        dns = resolve_dns(url.host, resolver=resolver)

    names = list(dns.names)
    if url.is_ip:
        frontends, issues = [], []
    else:
        frontends, issues = find_frontends(
            targets,
            names,
            regions=regions,
            workers=workers,
            client_factory_builder=client_factory_builder,
        )
    follow_names = _follow_names(frontends)
    if follow_names:
        extra, extra_issues = find_frontends(
            targets,
            follow_names,
            regions=regions,
            workers=workers,
            client_factory_builder=client_factory_builder,
        )
        issues.extend(extra_issues)
        known = {(item.get("account_label"), item.get("region"), item.get("id")) for item in frontends}
        for item in extra:
            key = (item.get("account_label"), item.get("region"), item.get("id"))
            if key not in known:
                item["matched_by"] = "入口资源的源站或端点"
                frontends.append(item)
                known.add(key)
        names.extend(follow_names)

    ip_matches: list[IpRecord] = []
    if not frontends:
        for ip in dns.ips:
            inventory = lookup_ip(
                ip,
                targets,
                regions=regions,
                workers=workers,
                client_factory_builder=client_factory_builder,
            )
            ip_matches.extend(inventory.records)
            issues.extend(inventory.issues)

    target_by_label = {target.label: target for target in targets}
    expanded: list[dict[str, Any]] = []
    seen_lbs: set[tuple[str, str, str]] = set()

    for frontend in frontends:
        item = dict(frontend)
        if frontend["kind"] in {"application", "network", "gateway", "classic"}:
            factory = (client_factory_builder or default_client_factory)(target_by_label[frontend["account_label"]])
            item["backend"] = expand_load_balancer(factory, frontend, url.host, url.path, url.port)
            seen_lbs.add((frontend["account_label"], frontend["region"], frontend["name"]))
        expanded.append(item)

    for record in ip_matches:
        parsed = parse_elb_description(record.description)
        if not parsed:
            continue
        key = (record.account_label, record.region, parsed["name"])
        if key in seen_lbs:
            continue
        target = target_by_label.get(record.account_label)
        if target is None:
            continue
        factory = (client_factory_builder or default_client_factory)(target)
        try:
            balancer = find_load_balancer_by_name(factory, record.region, parsed["name"], parsed["kind"])
        except Exception as exc:  # noqa: BLE001
            issues.append(ScanIssue(record.account_label, record.region, str(exc)))
            continue
        if not balancer:
            continue
        balancer["account_id"] = record.account_id
        balancer["account_label"] = record.account_label
        balancer["backend"] = expand_load_balancer(factory, balancer, url.host, url.path, url.port)
        balancer["matched_by"] = f"解析 IP {record.ip}"
        expanded.append(balancer)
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
        "issues": [issue.to_dict() for issue in _unique_issues(issues)],
    }


def _visible_ip_matches(ip_matches: list[IpRecord], frontends: list[dict[str, Any]]) -> list[IpRecord]:
    identified = {
        (item.get("account_label"), item.get("region"), item.get("name"))
        for item in frontends
        if item.get("kind") in {"application", "network", "gateway", "classic"}
    }
    visible: list[IpRecord] = []
    for record in ip_matches:
        parsed = parse_elb_description(record.description)
        if parsed and (record.account_label, record.region, parsed["name"]) in identified:
            continue
        visible.append(record)
    return visible


def _follow_names(frontends: list[dict[str, Any]]) -> list[str]:
    names: list[str] = []
    for item in frontends:
        for origin in item.get("origins") or []:
            host = origin.split(":")[0].strip().lower()
            if host and host not in names:
                names.append(host)
        for endpoint in item.get("endpoints") or []:
            if endpoint.startswith("arn:"):
                continue
            host = endpoint.strip().lower()
            if host and "." in host and host not in names:
                names.append(host)
        dns_name = (item.get("dns_name") or "").strip().lower()
        if dns_name and dns_name not in names and item.get("kind", "").startswith("apigateway"):
            names.append(dns_name)
    return names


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
