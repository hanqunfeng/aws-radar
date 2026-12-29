from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    build_inventory,
    build_targets,
    list_local_profiles,
    search_inventory,
)
from aws_ip_lookup.ip_lookup import lookup_ip
from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.models import Inventory
from aws_ip_lookup.ranges import classify_aws_ip, load_aws_ranges
from aws_ip_lookup.snapshot import load_snapshot, merge_snapshots, snapshot_inventory
from aws_ip_lookup.snapshot_query import (
    audit_security_groups_from_snapshot,
    filter_snapshot,
    lookup_elb_from_snapshot,
    lookup_endpoint_from_snapshot,
    lookup_instance_from_snapshot,
    sg_users_from_snapshot,
    trace_from_snapshot,
    who_allows_from_snapshot,
)
from aws_ip_lookup.snapshot_scan import build_snapshot
from aws_ip_lookup.report import format_lookup, format_snapshot_summary
from aws_ip_lookup.sg_audit import audit_security_groups, format_audit
from aws_ip_lookup.stale import format_stale, load_allowlist, stale_host_rules
from aws_ip_lookup.who_allows import format_who_allows, who_allows
from aws_ip_lookup.dns_lookup import format_dns_lookup, lookup_elb_dns
from aws_ip_lookup.endpoint_lookup import format_endpoint, lookup_endpoint
from aws_ip_lookup.scoped import (
    find_security_group_users,
    format_instance,
    format_security_group_users,
    lookup_instance,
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

    lookup = sub.add_parser(
        "lookup",
        help="查询一个或多个 IP",
        description=(
            "查出这个 IP 当前挂在哪个账号、哪个区域、哪块网卡或哪台实例上。"
            "结果还会包括安全组；如果是 EC2，还会显示机型，以及外网 IP 是弹性 IP "
            "还是自动分配的公网 IP。查单个公网 IP 时，会先按 AWS 公开地址段提示的区域扫描；"
            "这个区域没有找到资源时，再扫其余已开通区域。"
        ),
    )
    lookup.add_argument("ips", nargs="*", help="IP 地址或网段，例如 203.0.113.10 或 10.0.1.8/32")
    lookup.add_argument("--file", help="从文件读取 IP，每行一个")
    lookup.add_argument("--inventory", help="使用已生成的清单文件，不再现场扫描")
    lookup.add_argument("--json", action="store_true", help="输出 JSON")
    lookup.add_argument("--no-ranges", action="store_true", help="不查询 AWS 公开地址段")
    _add_scan_args(lookup)

    inventory = sub.add_parser(
        "inventory",
        help="导出所有账号和区域的完整快照",
        description=(
            "把指定账号、指定区域里查询会用到的资源导出成一份完整快照。"
            "快照里有 IP、实例、负载均衡、入口资源、安全组和数据库终端节点。"
            "后面的 lookup、lb、trace、who-allows、audit-sg、stale、instance、sg-users、endpoint "
            "都可以只读这份文件，不再访问 AWS。"
        ),
    )
    inventory.add_argument("-o", "--output", default="inventory.json", help="快照输出路径")
    _add_scan_args(inventory)

    merge = sub.add_parser(
        "merge-inventory",
        help="把多份完整快照合并成一份查询文件",
        description=(
            "把多份完整快照合并成一份查询文件。合并只读本地文件，不访问 AWS。"
            "按 account_id 合并；同一个账号出现多次时，保留导出时间更新的那一份。"
        ),
    )
    merge.add_argument("inputs", nargs="+", help="要合并的快照文件")
    merge.add_argument("-o", "--output", default="inventory.json", help="合并结果输出路径")

    audit = sub.add_parser(
        "audit-sg",
        help="核对安全组里的网段是否属于你的 AWS 资源",
        description="扫描安全组规则，并标出每条网段当前对应到了哪些资源。0.0.0.0/0 和 ::/0 不会出现在结果里。",
    )
    audit.add_argument("--inventory", help="已有清单；省略则先现场生成")
    audit.add_argument("--unmatched-hosts", action="store_true", help="只显示当前找不到归属的单个主机地址")
    audit.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(audit)

    trace = sub.add_parser(
        "trace",
        help="输入 URL，追踪它当前对应的 AWS 资源",
        description=(
            "输入完整 URL 或主机名，取出主机名、端口和路径，解析 DNS，再查找负载均衡、"
            "CloudFront、API Gateway、Global Accelerator，以及后面的实例。业务域名用这条命令，不要用 lb。"
        ),
    )
    trace.add_argument("url", help="完整 URL 或主机名，例如 https://api.example.com/orders")
    trace.add_argument("--inventory", help="使用已生成的完整快照，不再访问 AWS")
    trace.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(trace)

    lb = sub.add_parser(
        "lb",
        aliases=["dns"],
        help="输入负载均衡器 DNS，查出账号、区域和后端资源",
        description=(
            "当你手里是负载均衡器自己的 DNS 时，用这条命令查出账号、区域、状态、可用区和后端资源。"
            "不知道账号时也可以查。dns 是同一条命令的别名。业务域名请用 trace。"
        ),
    )
    lb.add_argument("name", help="负载均衡 DNS，例如 my-alb-123.elb.ap-northeast-1.amazonaws.com")
    lb.add_argument("--inventory", help="使用已生成的完整快照，不再访问 AWS")
    lb.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(lb)

    allows = sub.add_parser(
        "who-allows",
        help="反查哪些安全组规则引用了这个 IP、实例或负载均衡",
        description=(
            "查出哪些安全组规则指向了某个 IP、某台实例，或某个负载均衡器。"
            "规则里的网段包含这个资源的地址，或者规则直接引用了这个资源挂着的安全组，都会被列出来。"
        ),
    )
    allows.add_argument("subject", help="IP、实例 ID 或负载均衡 DNS")
    allows.add_argument("--inventory", help="使用已生成的完整快照，不再访问 AWS")
    allows.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(allows)

    stale = sub.add_parser(
        "stale",
        help="找出安全组里已经找不到对应资源的单个 IP",
        description=(
            "扫描指定账号、指定区域里的全部安全组，找出规则中的单个 IP。"
            "如果当前清单里已经没有资源挂着这个地址，就会把它列出来。"
            "只检查单个主机地址，不检查 10.0.0.0/8 这种网段。"
        ),
    )
    stale.add_argument("--inventory", help="已有清单；省略则先现场生成")
    stale.add_argument("--allowlist", "--whitelist", dest="allowlist", help="白名单文件。名单里的 IP 或网段不会被当成失效地址")
    stale.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(stale)

    instance = sub.add_parser(
        "instance",
        help="按实例 ID、账号 profile 和区域查询 EC2",
        description="已知实例 ID、账号 profile 和区域时，查询这台 EC2 的状态、机型、名称、内网 IP、外网 IP、VPC、子网和安全组。",
    )
    instance.add_argument("instance_id", help="实例 ID，例如 i-0webprod001")
    instance.add_argument("--profile", required=True, help="这台实例所在账号的 AWS profile")
    instance.add_argument("--region", required=True, help="这台实例所在区域，例如 ap-northeast-1")
    instance.add_argument("--inventory", help="使用已生成的完整快照，不再访问 AWS")
    instance.add_argument("--json", action="store_true", help="输出 JSON")

    sg_users = sub.add_parser(
        "sg-users",
        help="查询某个区域里哪些 EC2 和负载均衡器使用了指定安全组",
        description=(
            "已知账号、区域和安全组名称时，列出这个区域里正在使用它的 EC2 和负载均衡器。"
            "同一个区域的不同 VPC 里可以有同名安全组，结果会按安全组 ID 和 VPC 分开列出。"
        ),
    )
    sg_users.add_argument("group_name", help="安全组名称")
    sg_users.add_argument("--profile", required=True, help="安全组所在账号的 AWS profile")
    sg_users.add_argument("--region", required=True, help="安全组所在区域，例如 ap-northeast-1")
    sg_users.add_argument("--inventory", help="使用已生成的完整快照，不再访问 AWS")
    sg_users.add_argument("--json", action="store_true", help="输出 JSON")

    endpoint = sub.add_parser(
        "endpoint",
        help="查询 RDS、Aurora 或 ElastiCache 终端节点",
        description=(
            "输入数据库或 Redis 的主机名、主机:端口，或 redis://、jdbc: 连接串，"
            "查出它对应的 RDS、Aurora 或 ElastiCache 资源。"
            "结果包括资源类型、账号、区域、名称、引擎、版本、端口、状态和安全组。"
        ),
    )
    endpoint.add_argument("endpoint", help="主机名、host:port，或 redis://、jdbc: 连接串")
    endpoint.add_argument("--profile", help="只查这一个账号 profile")
    endpoint.add_argument("--region", help="只查这一个区域")
    endpoint.add_argument("--inventory", help="使用已生成的完整快照，不再访问 AWS")
    endpoint.add_argument("--json", action="store_true", help="输出 JSON")
    _add_scan_args(endpoint)

    sub.add_parser(
        "profiles",
        help="列出本机可用的 AWS profile",
        description="列出本机已经配置好的 AWS profile。只读取本机 AWS 配置，不访问云资源。",
    )
    return parser


def _load_inventory(path: str) -> Inventory:
    return snapshot_inventory(load_snapshot(path))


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


def _offline_snapshot_from_args(args: argparse.Namespace):
    accounts = _split_csv(getattr(args, "accounts", None))
    if getattr(args, "role_name", None) and not accounts:
        raise ValueError("使用 --role-name 时需要 --accounts，或去掉角色参数后搜索整份快照")
    snapshot = load_snapshot(args.inventory)
    return filter_snapshot(
        snapshot,
        profiles=_split_csv(getattr(args, "profiles", None)),
        accounts=accounts,
        regions=_split_csv(getattr(args, "regions", None)),
    )


def _offline_endpoint_snapshot_from_args(args: argparse.Namespace):
    accounts = _split_csv(getattr(args, "accounts", None))
    if getattr(args, "role_name", None) and not accounts:
        raise ValueError("使用 --role-name 时需要 --accounts，或去掉角色参数后搜索整份快照")
    snapshot = load_snapshot(args.inventory)
    profiles = [args.profile] if args.profile else _split_csv(args.profiles)
    regions = [args.region] if args.region else _split_csv(args.regions)
    return filter_snapshot(
        snapshot,
        profiles=profiles,
        accounts=accounts,
        regions=regions,
    )


def _offline_audit_snapshots_from_args(args: argparse.Namespace):
    accounts = _split_csv(getattr(args, "accounts", None))
    if getattr(args, "role_name", None) and not accounts:
        raise ValueError("使用 --role-name 时需要 --accounts，或去掉角色参数后搜索整份快照")
    snapshot = load_snapshot(args.inventory)
    scoped = filter_snapshot(
        snapshot,
        profiles=_split_csv(getattr(args, "profiles", None)),
        accounts=accounts,
        regions=_split_csv(getattr(args, "regions", None)),
    )
    return scoped, snapshot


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
            live_results[queries[0].text] = lookup_ip(
                queries[0].text,
                targets,
                regions=regions,
                workers=args.workers,
                use_ranges=not args.no_ranges,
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


def cmd_merge_inventory(args: argparse.Namespace) -> int:
    snapshots = [load_snapshot(path) for path in args.inputs]
    merged = merge_snapshots(snapshots, datetime.now(timezone.utc).isoformat())
    Path(args.output).write_text(json.dumps(merged.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    sys.stdout.write(f"已写入 {args.output}\n")
    return 0


def cmd_inventory(args: argparse.Namespace) -> int:
    snapshot = build_snapshot(
        _targets_from_args(args),
        regions=_split_csv(args.regions),
        workers=args.workers,
    )
    Path(args.output).write_text(json.dumps(snapshot.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    sys.stdout.write(format_snapshot_summary(snapshot))
    sys.stdout.write(f"已写入 {args.output}\n")
    return 1 if snapshot.issues else 0


def cmd_audit(args: argparse.Namespace) -> int:
    if args.inventory:
        scoped, full = _offline_audit_snapshots_from_args(args)
        findings = audit_security_groups_from_snapshot(scoped, full)
    else:
        targets = _targets_from_args(args)
        regions = _split_csv(args.regions)
        inventory = build_inventory(targets, regions=regions, workers=args.workers)
        findings = audit_security_groups(inventory, targets, regions=regions)
    if args.json:
        json.dump([item.to_dict() for item in findings], sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_audit(findings, only_unmatched_hosts=args.unmatched_hosts))
    return 0


def cmd_trace(args: argparse.Namespace) -> int:
    if args.inventory:
        result = trace_from_snapshot(args.url, _offline_snapshot_from_args(args))
    else:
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


def cmd_lb(args: argparse.Namespace) -> int:
    if args.inventory:
        result = lookup_elb_from_snapshot(args.name, _offline_snapshot_from_args(args))
    else:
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
    if result["load_balancers"]:
        return 0
    return 1


def cmd_who_allows(args: argparse.Namespace) -> int:
    if args.inventory:
        result = who_allows_from_snapshot(args.subject, _offline_snapshot_from_args(args))
    else:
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
    if args.inventory:
        scoped, full = _offline_audit_snapshots_from_args(args)
        findings = audit_security_groups_from_snapshot(scoped, full)
    else:
        targets = _targets_from_args(args)
        regions = _split_csv(args.regions)
        inventory = build_inventory(targets, regions=regions, workers=args.workers)
        findings = audit_security_groups(inventory, targets, regions=regions)
    allowlist = load_allowlist(args.allowlist) if args.allowlist else []
    findings = stale_host_rules(findings, allowlist=allowlist)
    if args.json:
        json.dump([item.to_dict() for item in findings], sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_stale(findings))
    return 0


def cmd_instance(args: argparse.Namespace) -> int:
    if args.inventory:
        snapshot = filter_snapshot(
            load_snapshot(args.inventory),
            profiles=[args.profile],
            regions=[args.region],
        )
        result = lookup_instance_from_snapshot(args.instance_id, args.profile, args.region, snapshot)
    else:
        result = lookup_instance(args.instance_id, args.profile, args.region)
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_instance(result))
    return 0


def cmd_sg_users(args: argparse.Namespace) -> int:
    if args.inventory:
        snapshot = filter_snapshot(
            load_snapshot(args.inventory),
            profiles=[args.profile],
            regions=[args.region],
        )
        result = sg_users_from_snapshot(args.group_name, args.profile, args.region, snapshot)
    else:
        result = find_security_group_users(args.group_name, args.profile, args.region)
    if args.json:
        json.dump(result, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(format_security_group_users(result))
    return 0 if result["groups"] else 1


def cmd_endpoint(args: argparse.Namespace) -> int:
    if args.inventory:
        result = lookup_endpoint_from_snapshot(args.endpoint, _offline_endpoint_snapshot_from_args(args))
    else:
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
        if args.command == "merge-inventory":
            return cmd_merge_inventory(args)
        if args.command == "audit-sg":
            return cmd_audit(args)
        if args.command == "trace":
            return cmd_trace(args)
        if args.command in {"lb", "dns"}:
            return cmd_lb(args)
        if args.command == "who-allows":
            return cmd_who_allows(args)
        if args.command == "stale":
            return cmd_stale(args)
        if args.command == "instance":
            return cmd_instance(args)
        if args.command == "sg-users":
            return cmd_sg_users(args)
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
