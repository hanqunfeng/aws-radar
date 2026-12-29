import pytest

from aws_ip_lookup.dns_lookup import format_dns_lookup, parse_elb_dns_input
from aws_ip_lookup.frontends import canonical_elb_dns, looks_like_elb_dns, region_hints


def test_canonical_elb_dns_strips_dualstack_and_zone():
    assert (
        canonical_elb_dns("dualstack.my-alb-123.elb.ap-northeast-1.amazonaws.com.")
        == "my-alb-123.elb.ap-northeast-1.amazonaws.com"
    )
    assert (
        canonical_elb_dns("ap-northeast-1a.my-alb-123.elb.ap-northeast-1.amazonaws.com")
        == "my-alb-123.elb.ap-northeast-1.amazonaws.com"
    )
    assert (
        canonical_elb_dns("internal-my-alb-123.elb.ap-northeast-1.amazonaws.com")
        == "internal-my-alb-123.elb.ap-northeast-1.amazonaws.com"
    )
    assert canonical_elb_dns("classic-123.ap-southeast-1.elb.amazonaws.com") == "classic-123.ap-southeast-1.elb.amazonaws.com"


def test_parse_elb_dns_input_accepts_hostname_and_rejects_custom_domain():
    assert parse_elb_dns_input("my-alb-123.elb.ap-northeast-1.amazonaws.com") == "my-alb-123.elb.ap-northeast-1.amazonaws.com"
    assert looks_like_elb_dns("my-alb-123.elb.ap-northeast-1.amazonaws.com")
    assert region_hints(["my-alb-123.elb.ap-northeast-1.amazonaws.com"]) == ["ap-northeast-1"]
    with pytest.raises(ValueError, match="自定义域名请用 aws-radar trace"):
        parse_elb_dns_input("api.example.com")


def test_parse_elb_dns_input_accepts_china_elb_hostname():
    dns_name = "example.elb.cn-north-1.amazonaws.com.cn"
    assert looks_like_elb_dns(dns_name)
    assert parse_elb_dns_input(dns_name) == dns_name
    assert region_hints([dns_name]) == ["cn-north-1"]
    assert canonical_elb_dns("cn-north-1a.example.elb.cn-north-1.amazonaws.com.cn") == dns_name


def test_format_dns_lookup_shows_account_and_target():
    text = format_dns_lookup(
        {
            "dns_name": "my-alb-123.elb.ap-northeast-1.amazonaws.com",
            "dns": {"ipv4": ["203.0.113.10"], "ipv6": [], "error": ""},
            "load_balancers": [
                {
                    "kind": "application",
                    "name": "my-alb",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "dns_name": "my-alb-123.elb.ap-northeast-1.amazonaws.com",
                    "scheme": "internet-facing",
                    "vpc_id": "vpc-1",
                    "security_groups": ["sg-0alb (alb-web)"],
                    "backend": {
                        "listeners": [
                            {
                                "listener": "HTTPS:443",
                                "rules": [
                                    {
                                        "priority": "default",
                                        "conditions": [],
                                        "actions": ["forward"],
                                        "targets": [
                                            {
                                                "type": "instance",
                                                "id": "i-0webprod001",
                                                "name": "web-prod-1",
                                                "port": 8080,
                                                "health": "healthy",
                                                "private_ip": "10.20.1.15",
                                                "target_group": "web",
                                                "security_groups": ["sg-0webprod (web)"],
                                            }
                                        ],
                                    }
                                ],
                                "notes": [],
                            }
                        ]
                    },
                }
            ],
            "issues": [],
        }
    )
    assert "111122223333" in text
    assert "ap-northeast-1" in text
    assert "i-0webprod001" in text
    assert "sg-0alb (alb-web)" in text
    assert "sg-0webprod (web)" in text


def test_format_dns_lookup_puts_account_on_first_line():
    text = format_dns_lookup(
        {
            "dns_name": "my-alb-123.elb.ap-northeast-1.amazonaws.com",
            "dns": {"ipv4": ["203.0.113.10"], "ipv6": [], "error": ""},
            "load_balancers": [
                {
                    "kind": "application",
                    "name": "my-alb",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "dns_name": "my-alb-123.elb.ap-northeast-1.amazonaws.com",
                }
            ],
            "issues": [],
        }
    )
    first = next(line for line in text.splitlines() if line.startswith("1. "))
    assert first == "1. 账号 111122223333（prod） / 区域 ap-northeast-1"
    assert "application  my-alb" in text


def test_format_dns_lookup_keeps_resolved_ips_without_eni_details():
    text = format_dns_lookup(
        {
            "dns_name": "my-alb-123.elb.ap-northeast-1.amazonaws.com",
            "dns": {"ipv4": ["203.0.113.10"], "ipv6": [], "error": ""},
            "load_balancers": [],
            "ip_matches": [
                {
                    "ip": "203.0.113.10",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "resource_id": "eni-0alb",
                    "security_groups": ["sg-0alb (alb-web)"],
                }
            ],
            "issues": [],
        }
    )
    assert "IPv4: 203.0.113.10" in text
    assert "解析出的 IP 当前落在这些资源上" not in text
    assert "eni-0alb" not in text


def test_lookup_elb_dns_does_not_scan_resolved_ips(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.dns_lookup import lookup_elb_dns
    from aws_ip_lookup.dnsresolve import DnsResult

    monkeypatch.setattr(
        "aws_ip_lookup.dns_lookup.resolve_dns",
        lambda host, resolver=None: DnsResult(
            host=host,
            chain=[host],
            ipv4=["10.20.1.8"],
            ipv6=[],
        ),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.dns_lookup.find_frontends",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "application",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "id": "arn:alb",
                    "name": "my-alb",
                    "dns_name": "internal-my-alb-123.elb.ap-northeast-1.amazonaws.com",
                    "scheme": "internal",
                    "vpc_id": "vpc-1",
                    "security_groups": ["sg-0alb (alb-web)"],
                }
            ],
            [],
        ),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.dns_lookup.expand_all_listeners",
        lambda factory, frontend: {"listeners": []},
    )
    monkeypatch.setattr(
        "aws_ip_lookup.dns_lookup.default_client_factory",
        lambda target: (lambda service, region: None),
    )

    def boom(*args, **kwargs):
        raise AssertionError("dns lookup should not scan resolved IPs")

    monkeypatch.setattr("aws_ip_lookup.dns_lookup.live_lookup", boom, raising=False)

    result = lookup_elb_dns(
        "internal-my-alb-123.elb.ap-northeast-1.amazonaws.com",
        [AccountTarget(label="prod", profile="prod")],
    )
    assert "ip_matches" not in result
    assert result["dns"]["ipv4"] == ["10.20.1.8"]
    assert result["load_balancers"][0]["name"] == "my-alb"


def test_summarize_rule_includes_source_ips_target_group_and_status():
    from aws_ip_lookup.frontends import _summarize_rule

    forwarded = _summarize_rule(
        {
            "Priority": "2",
            "IsDefault": False,
            "Conditions": [
                {
                    "Field": "source-ip",
                    "SourceIpConfig": {
                        "Values": [
                            "157.254.21.147/32",
                            "1.119.161.30/32",
                            "18.163.188.183/32",
                        ]
                    },
                }
            ],
            "Actions": [
                {
                    "Type": "forward",
                    "ForwardConfig": {
                        "TargetGroups": [
                            {
                                "TargetGroupArn": "arn:aws:elasticloadbalancing:us-west-2:687713327744:targetgroup/jenkins-new/2460b5d363acb47a"
                            }
                        ]
                    },
                }
            ],
        }
    )
    assert forwarded["conditions"] == [
        "source-ip 157.254.21.147/32, 1.119.161.30/32, 18.163.188.183/32"
    ]
    assert forwarded["actions"] == ["forward jenkins-new"]

    default = _summarize_rule(
        {
            "Priority": "default",
            "IsDefault": True,
            "Conditions": [],
            "Actions": [
                {
                    "Type": "fixed-response",
                    "FixedResponseConfig": {"StatusCode": "503", "ContentType": "text/plain"},
                }
            ],
        }
    )
    assert default["priority"] == "default"
    assert default["conditions"] == []
    assert default["actions"] == ["fixed-response HTTP 503"]


def test_lb_parser_accepts_dns_alias_and_profiles():
    from aws_ip_lookup.cli import build_parser

    lb_args = build_parser().parse_args(
        ["lb", "web-alb.elb.ap-northeast-1.amazonaws.com", "--profiles", "prod"]
    )
    dns_args = build_parser().parse_args(
        ["dns", "web-alb.elb.ap-northeast-1.amazonaws.com", "--profiles", "prod"]
    )
    assert lb_args.command in {"lb", "dns"}
    assert dns_args.command in {"lb", "dns"}
    assert lb_args.profiles == "prod"
    assert dns_args.profiles == "prod"


def test_lb_parser_accepts_profile_as_abbreviation_of_profiles():
    from aws_ip_lookup.cli import build_parser

    args = build_parser().parse_args(
        ["lb", "web-alb.elb.ap-northeast-1.amazonaws.com", "--profile", "prod"]
    )
    assert args.profiles == "prod"


def test_format_dns_lookup_shows_state_and_availability_zones():
    text = format_dns_lookup(
        {
            "dns_name": "my-alb-123.elb.ap-northeast-1.amazonaws.com",
            "dns": {"ipv4": ["203.0.113.10"], "ipv6": [], "error": ""},
            "load_balancers": [
                {
                    "kind": "application",
                    "name": "my-alb",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "dns_name": "my-alb-123.elb.ap-northeast-1.amazonaws.com",
                    "scheme": "internet-facing",
                    "state": "active",
                    "vpc_id": "vpc-1",
                    "availability_zones": ["ap-northeast-1a", "ap-northeast-1c"],
                    "security_groups": ["sg-0alb (alb-web)"],
                    "backend": {"listeners": []},
                }
            ],
            "issues": [],
        }
    )
    assert "状态: active" in text
    assert "可用区: ap-northeast-1a, ap-northeast-1c" in text


def test_format_dns_lookup_nests_ec2_details_under_forward_rule():
    text = format_dns_lookup(
        {
            "dns_name": "jenkins-585828066.us-west-2.elb.amazonaws.com",
            "dns": {"ipv4": ["44.227.205.93"], "ipv6": [], "error": ""},
            "load_balancers": [
                {
                    "kind": "application",
                    "name": "jenkins",
                    "account_id": "687713327744",
                    "account_label": "prod",
                    "region": "us-west-2",
                    "dns_name": "jenkins-585828066.us-west-2.elb.amazonaws.com",
                    "scheme": "internet-facing",
                    "vpc_id": "vpc-0849956e529f56190",
                    "security_groups": ["sg-0b03c9eb66ab60247 (default)"],
                    "backend": {
                        "listeners": [
                            {
                                "listener": "HTTP:80",
                                "rules": [
                                    {
                                        "priority": "2",
                                        "conditions": ["source-ip 157.254.21.147/32"],
                                        "actions": ["forward jenkins-new"],
                                        "targets": [
                                            {
                                                "type": "instance",
                                                "id": "i-01222e4f57938cfd4",
                                                "name": "jenkins",
                                                "instance_type": "t3.xlarge",
                                                "state": "running",
                                                "private_ip": "172.31.23.229",
                                                "public_ip": "54.69.236.41",
                                                "public_ip_kind": "elastic",
                                                "allocation_id": "eipalloc-040c46d0290887bbd",
                                                "vpc_id": "vpc-0849956e529f56190",
                                                "port": 8080,
                                                "health": "unhealthy",
                                                "target_group": "jenkins-new",
                                                "security_groups": ["sg-0b217950e5786e50b (new-vpn)"],
                                            }
                                        ],
                                    },
                                    {
                                        "priority": "default",
                                        "conditions": [],
                                        "actions": ["fixed-response HTTP 503"],
                                        "targets": [],
                                    },
                                ],
                                "notes": [],
                            }
                        ]
                    },
                }
            ],
            "issues": [],
        }
    )
    rule_index = text.index("规则 2:")
    default_index = text.index("规则 default:")
    instance_index = text.index("i-01222e4f57938cfd4")
    assert rule_index < instance_index < default_index
    assert "机型: t3.xlarge" in text
    assert "公网 IP: 54.69.236.41（弹性 IP，eipalloc-040c46d0290887bbd）" in text
    assert "健康状态: unhealthy" in text
