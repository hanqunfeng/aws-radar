from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    build_inventory,
    build_targets,
    list_local_profiles,
    live_lookup,
    search_inventory,
)
from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.models import Inventory
from aws_ip_lookup.ranges import classify_aws_ip, load_aws_ranges
from aws_ip_lookup.report import format_inventory_summary, format_lookup
from aws_ip_lookup.sg_audit import audit_security_groups, format_audit
from aws_ip_lookup.stale import format_stale, load_allowlist, stale_host_rules
from aws_ip_lookup.who_allows import format_who_allows, who_allows
from aws_ip_lookup.dns_lookup import format_dns_lookup, lookup_elb_dns
from aws_ip_lookup.endpoint_lookup import format_endpoint, lookup_endpoint
from aws_ip_lookup.scoped import (
    find_security_group_users,
    format_instance,
    format_load_balancer,
    format_security_group_users,
    lookup_instance,
    lookup_load_balancer,
)
from aws_ip_lookup.trace import trace_url
from aws_ip_lookup.trace_report import format_trace


def _split_csv(value: str | None) -> list[str] | None:
    if not value:
        return None
    items = [part.strip() for part in value.split(",") if part.strip()]
    return items or None


def _add_scan_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--profiles", help="要扫描的 AWS profile，逗号分隔。默认使用本机全部 profile")
    parser.add_argument("--regions", help="要扫描的区域，逗号分隔。默认扫描各账号已开通区域")
    parser.add_argument("--role-name", help="跨账号扮演的角色名，例如 OrganizationAccountAccessRole")
    parser.add_argument("--accounts", help="配合 --role-name 使用的账号 ID，逗号分隔")
    parser.add_argument("--source-profile", help="扮演角色时使用的源 profile")
    parser.add_argument("--workers", type=int, default=12, help="并发扫描数，默认 12")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-radar",
        description="输入一个 IP 或 URL，查出它当前对应的 AWS 账号、区域和资源。",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    lookup = sub.add_parser("lookup", help="查询一个或多个 IP")
    lookup.add_argument("ips", nargs="*", help="IP 地址或网段，例如 203.0.113.10 或 10.0.1.8/32")
    lookup.add_argument("--file", help="从文件读取 IP，每行一个")
    lookup.add_argument("--inventory", help="使用已生成的清单文件，不再现场扫描")
    lookup.add_argument("--json", action="store_true", help="输出 JSON")
    lookup.add_argument("--no-ranges", action="store_true", help="不查询 AWS 公开地址段")
    _add_scan_args(lookup)

    inventory = sub.add_parser("inventory", help="导出所有账号和区域的 IP 清单")
    inventory.add_argument("-o", "--output", default="inventory.json", help="清单输出路径")
    _add_scan_args(inventory)

    audit = sub.add_parser("audit-sg", help="核对安全组里的网段是否属于你的 AWS 资源")
    audit.add_argument("--inventory", help="已有清单；省略则先现场生成")
    audit.add_argument("--unmatched-hosts", action="store_true", help="只显示当前找不到归属的单个主机地址")
    audit.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(audit)

    trace = sub.add_parser("trace", help="输入 URL，追踪它当前对应的 AWS 资源")
    trace.add_argument("url", help="完整 URL 或主机名，例如 https://api.example.com/orders")
    trace.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(trace)

    dns = sub.add_parser("dns", help="输入负载均衡器 DNS，查出账号、区域和后端资源")
    dns.add_argument("name", help="负载均衡 DNS，例如 my-alb-123.elb.ap-northeast-1.amazonaws.com")
    dns.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(dns)

    allows = sub.add_parser("who-allows", help="反查哪些安全组规则引用了这个 IP、实例或负载均衡")
    allows.add_argument("subject", help="IP、实例 ID 或负载均衡 DNS")
    allows.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(allows)

    stale = sub.add_parser("stale", help="找出安全组里已经找不到对应资源的单个 IP")
    stale.add_argument("--inventory", help="已有清单；省略则先现场生成")
    stale.add_argument("--allowlist", "--whitelist", dest="allowlist", help="白名单文件。名单里的 IP 或网段不会被当成失效地址")
    stale.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(stale)

    instance = sub.add_parser("instance", help="按实例 ID、账号 profile 和区域查询 EC2")
    instance.add_argument("instance_id", help="实例 ID，例如 i-0webprod001")
    instance.add_argument("--profile", required=True, help="这台实例所在账号的 AWS profile")
    instance.add_argument("--region", required=True, help="这台实例所在区域，例如 ap-northeast-1")
    instance.add_argument("--json", action="store_true", help="输出 JSON")

    sg_users = sub.add_parser("sg-users", help="查询某个区域里哪些 EC2 和负载均衡器使用了指定安全组")
    sg_users.add_argument("group_name", help="安全组名称")
    sg_users.add_argument("--profile", required=True, help="安全组所在账号的 AWS profile")
    sg_users.add_argument("--region", required=True, help="安全组所在区域，例如 ap-northeast-1")
    sg_users.add_argument("--json", action="store_true", help="输出 JSON")

    lb = sub.add_parser("lb", help="按账号 profile、区域和 DNS 查询负载均衡器基本信息")
    lb.add_argument("dns_name", help="负载均衡 DNS，例如 my-alb-123.elb.ap-northeast-1.amazonaws.com")
    lb.add_argument("--profile", required=True, help="负载均衡器所在账号的 AWS profile")
    lb.add_argument("--region", required=True, help="负载均衡器所在区域，例如 ap-northeast-1")
    lb.add_argument("--json", action="store_true", help="输出 JSON")

    endpoint = sub.add_parser("endpoint", help="查询 RDS、Aurora 或 ElastiCache 终端节点")
    endpoint.add_argument("endpoint", help="主机名、host:port，或 redis://、jdbc: 连接串")
    endpoint.add_argument("--profile", help="只查这一个账号 profile")
    endpoint.add_argument("--region", help="只查这一个区域")
    endpoint.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(endpoint)

    sub.add_parser("profiles", help="列出本机可用的 AWS profile")
    return parser


def _load_inventory(path: str) -> Inventory:
    return Inventory.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def _read_queries(args: argparse.Namespace) -> list[str]:
    values = list(args.ips)
    if args.file:
        values.extend(
            line.strip()
            for line in Path(args.file).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        )
    if not values and not sys.stdin.isatty():
        values.extend(line.strip() for line in sys.stdin if line.strip())
    if not values:
        raise SystemExit("请提供至少一个 IP，例如: aws-radar lookup 203.0.113.10")
    return values


def _targets_from_args(args: argparse.Namespace) -> list[AccountTarget]:
    return build_targets(
        profiles=_split_csv(getattr(args, "profiles", None)),
        role_name=getattr(args, "role_name", None),
        account_ids=_split_csv(getattr(args, "accounts", None)),
        source_profile=getattr(args, "source_profile", None),
    )


def _hints_for(ip: str, disabled: bool) -> tuple[list, str]:
    if disabled:
        return [], ""
    try:
        ranges = load_aws_ranges()
        return classify_aws_ip(ip, ranges), ""
    except Exception as exc:  # noqa: BLE001 - lookup should still succeed without range data
        return [], str(exc)


def cmd_lookup(args: argparse.Namespace) -> int:
    queries = [parse_query(value) for value in _read_queries(args)]
    inventory: Inventory | None = None
    live_results: dict[str, Inventory] = {}

    if args.inventory:
        inventory = _load_inventory(args.inventory)
    else:
        targets = _targets_from_args(args)
        regions = _split_csv(args.regions)
        if len(queries) == 1 and queries[0].exact:
            live_results[queries[0].text] = live_lookup(
                queries[0], targets, regions=regions, workers=args.workers
            )
        else:
            inventory = build_inventory(targets, regions=regions, workers=args.workers)

    exit_code = 0
    json_payload = []
    for query in queries:
        if inventory is not None:
            matches = search_inventory(inventory, query)
            used = inventory
        else:
            used = live_results[query.text]
            matches = used.records
        hints, range_error = ([], "")
        if query.exact:
            hints, range_error = _hints_for(query.text, args.no_ranges)
        if not matches:
            exit_code = 1
        if args.json:
            json_payload.append(
                {
                    "query": query.text,
                    "matches": [item.to_dict() for item in matches],
                    "aws_range_hints": [item.to_dict() for item in hints],
                    "issues": [item.to_dict() for item in (used.issues if used else [])],
                }
            )
        else:
            sys.stdout.write(
                format_lookup(
                    query,
                    matches,
                    used,
                    hints,
                    range_error,
                    show_ranges=not args.no_ranges,
                )
            )
            if query is not queries[-1]:
                sys.stdout.write("\n")
    if args.json:
        json.dump(json_payload if len(json_payload) > 1 else json_payload[0], sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    return exit_code


def cmd_inventory(args: argparse.Namespace) -> int:
    inventory = build_inventory(
        _targets_from_args(args),
        regions=_split_csv(args.regions),
        workers=args.workers,
    )
    Path(args.output).write_text(json.dumps(inventory.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    sys.stdout.write(format_inventory_summary(inventory))
    sys.stdout.write(f"已写入 {args.output}\n")
    return 1 if inventory.issues else 0


def cmd_audit(args: argparse.Namespace) -> int:
    targets = _targets_from_args(args)
    regions = _split_csv(args.regions)
    if args.inventory:
        inventory = _load_inventory(args.inventory)
    else:
        inventory = build_inventory(targets, regions=regions, workers=args.workers)
    findings = audit_security_groups(inventory, targets, regions=regions)
    if args.json:
        json.dump([item.to_dict() for item in findings], sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_audit(findings, only_unmatched_hosts=args.unmatched_hosts))
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    result = trace_url(
        args.url,
        _targets_from_args(args),
        regions=_split_csv(args.regions),
        workers=args.workers,
    )
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_trace(result))
    if result["frontends"] or result["ip_matches"]:
        return 0
    return 1


def cmd_dns(args: argparse.Namespace) -> int:
    result = lookup_elb_dns(
        args.name,
        _targets_from_args(args),
        regions=_split_csv(args.regions),
        workers=args.workers,
    )
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_dns_lookup(result))
    if result["load_balancers"] or result["ip_matches"]:
        return 0
    return 1


def cmd_who_allows(args: argparse.Namespace) -> int:
    result = who_allows(
        args.subject,
        _targets_from_args(args),
        regions=_split_csv(args.regions),
        workers=args.workers,
    )
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_who_allows(result))
    return 0 if result["rules"] or result["resources"] else 1


def cmd_stale(args: argparse.Namespace) -> int:
    targets = _targets_from_args(args)
    regions = _split_csv(args.regions)
    if args.inventory:
        inventory = _load_inventory(args.inventory)
    else:
        inventory = build_inventory(targets, regions=regions, workers=args.workers)
    allowlist = load_allowlist(args.allowlist) if args.allowlist else []
    findings = stale_host_rules(
        audit_security_groups(inventory, targets, regions=regions),
        allowlist=allowlist,
    )
    if args.json:
        json.dump([item.to_dict() for item in findings], sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_stale(findings))
    return 0


def cmd_instance(args: argparse.Namespace) -> int:
    result = lookup_instance(args.instance_id, args.profile, args.region)
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_instance(result))
    return 0


def cmd_lb(args: argparse.Namespace) -> int:
    result = lookup_load_balancer(args.dns_name, args.profile, args.region)
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_load_balancer(result))
    return 0


def cmd_sg_users(args: argparse.Namespace) -> int:
    result = find_security_group_users(args.group_name, args.profile, args.region)
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_security_group_users(result))
    return 0 if result["groups"] else 1


def cmd_endpoint(args: argparse.Namespace) -> int:
    profiles = [args.profile] if args.profile else _split_csv(args.profiles)
    regions = [args.region] if args.region else _split_csv(args.regions)
    result = lookup_endpoint(
        args.endpoint,
        build_targets(profiles, args.role_name, _split_csv(args.accounts), args.source_profile),
        regions=regions,
    )
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_endpoint(result))
    return 0 if result["matches"] else 1


def cmd_profiles(_: argparse.Namespace) -> int:
    profiles = list_local_profiles()
    if not profiles:
        print("没有找到 AWS profile。请先配置 ~/.aws/credentials 或 aws configure。")
        return 1
    for profile in profiles:
        print(profile)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "lookup":
            return cmd_lookup(args)
        if args.command == "inventory":
            return cmd_inventory(args)
        if args.command == "audit-sg":
            return cmd_audit(args)
        if args.command == "trace":
            return cmd_trace(args)
        if args.command == "dns":
            return cmd_dns(args)
        if args.command == "who-allows":
            return cmd_who_allows(args)
        if args.command == "stale":
            return cmd_stale(args)
        if args.command == "instance":
            return cmd_instance(args)
        if args.command == "sg-users":
            return cmd_sg_users(args)
        if args.command == "lb":
            return cmd_lb(args)
        if args.command == "endpoint":
            return cmd_endpoint(args)
        if args.command == "profiles":
            return cmd_profiles(args)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("已取消", file=sys.stderr)
        return 130
    parser.error(f"未知命令: {args.command}")
    return 2
