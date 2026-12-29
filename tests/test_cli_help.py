import pytest

from aws_ip_lookup.cli import build_parser

LOOKUP_DESCRIPTION = (
    "查出这个 IP 当前挂在哪个账号、哪个区域、哪块网卡或哪台实例上。"
    "结果还会包括安全组；如果是 EC2，还会显示机型，以及外网 IP 是弹性 IP "
    "还是自动分配的公网 IP。查单个公网 IP 时，会先按 AWS 公开地址段提示的区域扫描；"
    "这个区域没有找到资源时，再扫其余已开通区域。"
)
LB_DESCRIPTION = (
    "当你手里是负载均衡器自己的 DNS 时，用这条命令查出账号、区域、状态、可用区和后端资源。"
    "不知道账号时也可以查。dns 是同一条命令的别名。业务域名请用 trace。"
)
PROFILES_DESCRIPTION = "列出本机已经配置好的 AWS profile。只读取本机 AWS 配置，不访问云资源。"

COMMAND_DESCRIPTIONS = {
    "lookup": LOOKUP_DESCRIPTION,
    "inventory": (
        "把指定账号、指定区域里查询会用到的资源导出成一份完整快照。"
        "快照里有 IP、实例、负载均衡、入口资源、安全组和数据库终端节点。"
        "后面的 lookup、lb、trace、who-allows、audit-sg、stale、instance、sg-users、endpoint "
        "都可以只读这份文件，不再访问 AWS。"
    ),
    "merge-inventory": (
        "把多份完整快照合并成一份查询文件。合并只读本地文件，不访问 AWS。"
        "按 account_id 合并；同一个账号出现多次时，保留导出时间更新的那一份。"
    ),
    "audit-sg": "扫描安全组规则，并标出每条网段当前对应到了哪些资源。0.0.0.0/0 和 ::/0 不会出现在结果里。",
    "trace": (
        "输入完整 URL 或主机名，取出主机名、端口和路径，解析 DNS，再查找负载均衡、"
        "CloudFront、API Gateway、Global Accelerator，以及后面的实例。业务域名用这条命令，不要用 lb。"
    ),
    "lb": LB_DESCRIPTION,
    "who-allows": (
        "查出哪些安全组规则指向了某个 IP、某台实例，或某个负载均衡器。"
        "规则里的网段包含这个资源的地址，或者规则直接引用了这个资源挂着的安全组，都会被列出来。"
    ),
    "stale": (
        "扫描指定账号、指定区域里的全部安全组，找出规则中的单个 IP。"
        "如果当前清单里已经没有资源挂着这个地址，就会把它列出来。"
        "只检查单个主机地址，不检查 10.0.0.0/8 这种网段。"
    ),
    "instance": "已知实例 ID、账号 profile 和区域时，查询这台 EC2 的状态、机型、名称、内网 IP、外网 IP、VPC、子网和安全组。",
    "sg-users": (
        "已知账号、区域和安全组名称时，列出这个区域里正在使用它的 EC2 和负载均衡器。"
        "同一个区域的不同 VPC 里可以有同名安全组，结果会按安全组 ID 和 VPC 分开列出。"
    ),
    "endpoint": (
        "输入数据库或 Redis 的主机名、主机:端口，或 redis://、jdbc: 连接串，"
        "查出它对应的 RDS、Aurora 或 ElastiCache 资源。"
        "结果包括资源类型、账号、区域、名称、引擎、版本、端口、状态和安全组。"
    ),
    "profiles": PROFILES_DESCRIPTION,
}


def _help_text(argv: list[str], capsys: pytest.CaptureFixture[str]) -> str:
    with pytest.raises(SystemExit) as exc:
        build_parser().parse_args(argv)
    assert exc.value.code == 0
    return capsys.readouterr().out


def _normalize(text: str) -> str:
    return " ".join(text.split())


def test_each_subcommand_help_includes_full_description(capsys):
    for command, description in COMMAND_DESCRIPTIONS.items():
        text = _help_text([command, "--help"], capsys)
        normalized = _normalize(text)
        assert _normalize(description) in normalized
        usage_at = normalized.find("usage:")
        description_at = normalized.find(_normalize(description)[:12])
        options_at = normalized.find("options:")
        assert usage_at != -1
        assert description_at != -1
        assert options_at != -1
        assert usage_at < description_at < options_at


def test_dns_help_uses_lb_description(capsys):
    text = _help_text(["dns", "--help"], capsys)
    assert _normalize(LB_DESCRIPTION) in _normalize(text)


def test_top_level_help_keeps_short_command_summaries(capsys):
    text = _help_text(["--help"], capsys)
    normalized = _normalize(text)
    assert "查询一个或多个 IP" in text
    assert _normalize(LOOKUP_DESCRIPTION) not in normalized
    assert "列出本机可用的 AWS profile" in text
    assert _normalize(PROFILES_DESCRIPTION) not in normalized
