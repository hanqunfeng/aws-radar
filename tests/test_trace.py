from aws_ip_lookup.dnsresolve import resolve_dns
from aws_ip_lookup.elb_match import host_matches, path_matches, select_listener_rules
from aws_ip_lookup.frontends import parse_elb_description, region_hints
from aws_ip_lookup.trace_report import format_trace
from aws_ip_lookup.url_input import parse_url_target


def test_parse_full_url_and_bare_host():
    url = parse_url_target("https://api.example.com/orders?x=1")
    assert url.host == "api.example.com"
    assert url.port == 443
    assert url.path == "/orders"
    bare = parse_url_target("api.example.com/health")
    assert bare.scheme == "https"
    assert bare.path == "/health"


def test_dns_follows_cname_chain():
    records = {
        ("api.example.com", "CNAME"): ["alb.example.internal"],
        ("alb.example.internal", "CNAME"): ["demo-123.elb.ap-northeast-1.amazonaws.com"],
        ("demo-123.elb.ap-northeast-1.amazonaws.com", "A"): ["203.0.113.10", "203.0.113.11"],
    }

    def resolver(name: str, record_type: str) -> list[str]:
        return list(records.get((name, record_type), []))

    result = resolve_dns("api.example.com", resolver=resolver)
    assert result.chain == [
        "api.example.com",
        "alb.example.internal",
        "demo-123.elb.ap-northeast-1.amazonaws.com",
    ]
    assert result.ipv4 == ["203.0.113.10", "203.0.113.11"]
    assert region_hints(result.names) == ["ap-northeast-1"]


def test_alb_path_and_host_rules():
    assert path_matches("/orders/*", "/orders/1")
    assert not path_matches("/orders/*", "/users/1")
    assert host_matches("*.example.com", "api.example.com")

    rules = [
        {
            "Priority": "10",
            "Conditions": [
                {"Field": "host-header", "HostHeaderConfig": {"Values": ["api.example.com"]}},
                {"Field": "path-pattern", "PathPatternConfig": {"Values": ["/orders/*"]}},
            ],
            "Actions": [{"Type": "forward", "TargetGroupArn": "arn:orders"}],
        },
        {
            "IsDefault": True,
            "Actions": [{"Type": "forward", "TargetGroupArn": "arn:default"}],
        },
    ]
    chosen = select_listener_rules(rules, "api.example.com", "/orders/1")
    assert chosen["selected"]["Actions"][0]["TargetGroupArn"] == "arn:orders"
    fallback = select_listener_rules(rules, "api.example.com", "/health")
    assert fallback["used_default"] is True


def test_uncertain_rule_does_not_claim_a_single_backend():
    rules = [
        {
            "Priority": "5",
            "Conditions": [{"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "X-Env", "Values": ["prod"]}}],
            "Actions": [{"Type": "forward", "TargetGroupArn": "arn:prod"}],
        },
        {
            "IsDefault": True,
            "Actions": [{"Type": "forward", "TargetGroupArn": "arn:default"}],
        },
    ]
    chosen = select_listener_rules(rules, "api.example.com", "/")
    assert chosen["selected"] is None
    assert len(chosen["possible"]) == 2


def test_parse_elb_eni_description():
    assert parse_elb_description("ELB app/web-alb/50dc6c495c0c9188") == {"kind": "app", "name": "web-alb"}
    assert parse_elb_description("ELB classic-lb") == {"kind": "classic", "name": "classic-lb"}


def test_format_trace_includes_backend_target():
    text = format_trace(
        {
            "url": {
                "display": "https://api.example.com/orders",
                "host": "api.example.com",
                "path": "/orders",
            },
            "dns": {
                "chain": ["api.example.com", "demo.elb.ap-northeast-1.amazonaws.com"],
                "ipv4": ["203.0.113.10"],
                "ipv6": [],
                "error": "",
            },
            "frontends": [
                {
                    "kind": "application",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "name": "web-alb",
                    "dns_name": "demo.elb.ap-northeast-1.amazonaws.com",
                    "security_groups": ["sg-0alb (alb-web)"],
                    "backend": {
                        "listener": "HTTPS:443",
                        "used_default": False,
                        "uncertain": False,
                        "rules": [
                            {
                                "priority": "10",
                                "conditions": ["path-pattern"],
                                "actions": ["forward"],
                                "targets": [
                                    {
                                        "type": "instance",
                                        "id": "i-0webprod001",
                                        "name": "web-prod-1",
                                        "port": 8080,
                                        "health": "healthy",
                                        "private_ip": "10.20.1.15",
                                        "target_group": "orders",
                                        "security_groups": ["sg-0webprod (web)"],
                                    }
                                ],
                            }
                        ],
                        "notes": [],
                    },
                }
            ],
            "ip_matches": [],
            "issues": [],
        }
    )
    assert "web-alb" in text
    assert "i-0webprod001" in text
    assert "ap-northeast-1" in text
    assert "sg-0alb (alb-web)" in text
    assert "sg-0webprod (web)" in text


def test_format_trace_nests_ec2_details_under_matched_rule():
    text = format_trace(
        {
            "url": {
                "display": "https://api.example.com/orders",
                "host": "api.example.com",
                "path": "/orders",
            },
            "dns": {
                "chain": ["api.example.com"],
                "ipv4": ["203.0.113.10"],
                "ipv6": [],
                "error": "",
            },
            "frontends": [
                {
                    "kind": "application",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "name": "web-alb",
                    "dns_name": "demo.elb.ap-northeast-1.amazonaws.com",
                    "security_groups": ["sg-0alb (alb-web)"],
                    "backend": {
                        "listener": "HTTPS:443",
                        "used_default": False,
                        "uncertain": False,
                        "rules": [
                            {
                                "priority": "10",
                                "conditions": ["path-pattern /orders/*"],
                                "actions": ["forward orders"],
                                "targets": [
                                    {
                                        "type": "instance",
                                        "id": "i-0webprod001",
                                        "name": "web-prod-1",
                                        "instance_type": "t3.medium",
                                        "state": "running",
                                        "private_ip": "10.20.1.15",
                                        "public_ip": "203.0.113.10",
                                        "public_ip_kind": "elastic",
                                        "allocation_id": "eipalloc-0webprod",
                                        "vpc_id": "vpc-1",
                                        "port": 8080,
                                        "health": "healthy",
                                        "target_group": "orders",
                                        "security_groups": ["sg-0webprod (web)"],
                                    }
                                ],
                            }
                        ],
                        "notes": [],
                    },
                }
            ],
            "ip_matches": [],
            "issues": [],
        }
    )
    rule_index = text.index("规则 10:")
    instance_index = text.index("i-0webprod001")
    assert rule_index < instance_index
    assert "机型: t3.medium" in text
    assert "公网 IP: 203.0.113.10（弹性 IP，eipalloc-0webprod）" in text
    assert "后端目标:" not in text


def test_format_trace_puts_account_on_first_line():
    text = format_trace(
        {
            "url": {
                "display": "https://api.example.com/",
                "host": "api.example.com",
                "path": "/",
            },
            "dns": {
                "chain": ["api.example.com"],
                "ipv4": ["203.0.113.10"],
                "ipv6": [],
                "error": "",
            },
            "frontends": [
                {
                    "kind": "application",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "name": "web-alb",
                    "dns_name": "demo.elb.ap-northeast-1.amazonaws.com",
                }
            ],
            "ip_matches": [],
            "issues": [],
        }
    )
    first = next(line for line in text.splitlines() if line.startswith("1. "))
    assert first == "1. 账号 111122223333（prod） / 区域 ap-northeast-1"
    assert "Application Load Balancer" in text
    assert "名称: web-alb" in text


def test_format_trace_omits_missing_ip_note_when_frontend_found():
    text = format_trace(
        {
            "url": {
                "display": "https://jenkins.example.com/",
                "host": "jenkins.example.com",
                "path": "/",
            },
            "dns": {
                "chain": ["jenkins.example.com"],
                "ipv4": ["203.0.113.10"],
                "ipv6": [],
                "error": "",
            },
            "frontends": [
                {
                    "kind": "application",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "us-west-2",
                    "name": "jenkins",
                    "dns_name": "jenkins-123.elb.us-west-2.amazonaws.com",
                    "security_groups": ["sg-0alb (default)"],
                }
            ],
            "ip_matches": [],
            "issues": [],
        }
    )
    assert "IPv4: 203.0.113.10" in text
    assert "解析出的 IP 当前落在这些资源上" not in text
    assert "解析出的 IP 没有出现在已扫描账号当前挂载的地址里" not in text
    assert "eni-0alb" not in text


def test_format_trace_skips_frontend_miss_note_for_ip_input():
    text = format_trace(
        {
            "url": {
                "display": "https://54.69.236.41/",
                "host": "54.69.236.41",
                "path": "/",
                "is_ip": True,
            },
            "dns": {
                "chain": ["54.69.236.41"],
                "ipv4": ["54.69.236.41"],
                "ipv6": [],
                "error": "",
            },
            "frontends": [],
            "ip_matches": [
                {
                    "ip": "54.69.236.41",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "us-west-2",
                    "resource_id": "eni-0web",
                    "instance_id": "i-0webprod001",
                    "security_groups": ["sg-0web (web)"],
                }
            ],
            "issues": [],
        }
    )
    assert "没有找到与这个地址直接对应的负载均衡" not in text
    assert "i-0webprod001" in text


def test_format_trace_still_lists_instance_ip_matches():
    text = format_trace(
        {
            "url": {
                "display": "https://app.example.com/",
                "host": "app.example.com",
                "path": "/",
            },
            "dns": {
                "chain": ["app.example.com"],
                "ipv4": ["203.0.113.20"],
                "ipv6": [],
                "error": "",
            },
            "frontends": [],
            "ip_matches": [
                {
                    "ip": "203.0.113.20",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "us-west-2",
                    "resource_id": "eni-0web",
                    "instance_id": "i-0webprod001",
                    "description": "",
                    "security_groups": ["sg-0web (web)"],
                }
            ],
            "issues": [],
        }
    )
    assert "解析出的 IP 当前落在这些资源上" in text
    assert "203.0.113.20" in text
    assert "i-0webprod001" in text


def test_trace_url_omits_identified_elb_ip_matches(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.dnsresolve import DnsResult
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.trace.resolve_dns",
        lambda host, resolver=None: DnsResult(
            host=host,
            chain=[host, "jenkins-123.elb.us-west-2.amazonaws.com"],
            ipv4=["203.0.113.10", "203.0.113.11"],
            ipv6=[],
        ),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.trace.find_frontends",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "application",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "us-west-2",
                    "id": "arn:alb",
                    "name": "jenkins",
                    "dns_name": "jenkins-123.elb.us-west-2.amazonaws.com",
                    "scheme": "internet-facing",
                    "vpc_id": "vpc-1",
                    "security_groups": ["sg-0alb (default)"],
                }
            ],
            [],
        ),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.trace.expand_load_balancer",
        lambda factory, frontend, host, path, port: {"listener": "HTTP:80", "rules": [], "notes": []},
    )
    monkeypatch.setattr(
        "aws_ip_lookup.trace.default_client_factory",
        lambda target: (lambda service, region: None),
    )

    def boom(*args, **kwargs):
        raise AssertionError("trace should not scan resolved IPs after finding a frontend")

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", boom)

    result = trace_url(
        "https://jenkins-123.elb.us-west-2.amazonaws.com/",
        [AccountTarget(label="prod", profile="prod")],
    )
    assert result["frontends"][0]["name"] == "jenkins"
    assert result["ip_matches"] == []
    assert result["dns"]["ipv4"] == ["203.0.113.10", "203.0.113.11"]


def test_trace_url_keeps_instance_ip_matches(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.dnsresolve import DnsResult
    from aws_ip_lookup.models import Inventory, IpRecord
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.trace.resolve_dns",
        lambda host, resolver=None: DnsResult(
            host=host,
            chain=[host],
            ipv4=["203.0.113.20"],
            ipv6=[],
        ),
    )
    monkeypatch.setattr("aws_ip_lookup.trace.find_frontends", lambda *args, **kwargs: ([], []))

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        return Inventory(
            generated_at="",
            records=[
                IpRecord(
                    ip="203.0.113.20",
                    scope="public",
                    account_id="111122223333",
                    account_label="prod",
                    region="us-west-2",
                    resource_type="eni",
                    resource_id="eni-0web",
                    instance_id="i-0webprod001",
                    description="",
                    security_groups=("sg-0web (web)",),
                )
            ],
        )

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)

    result = trace_url(
        "https://app.example.com/",
        [AccountTarget(label="prod", profile="prod")],
    )
    assert result["frontends"] == []
    assert result["ip_matches"][0]["instance_id"] == "i-0webprod001"
    assert result["ip_matches"][0]["ip"] == "203.0.113.20"


def test_trace_url_keeps_elb_ip_match_when_balancer_not_recovered(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.dnsresolve import DnsResult
    from aws_ip_lookup.models import Inventory, IpRecord
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.trace.resolve_dns",
        lambda host, resolver=None: DnsResult(
            host=host,
            chain=[host],
            ipv4=["203.0.113.10"],
            ipv6=[],
        ),
    )
    monkeypatch.setattr("aws_ip_lookup.trace.find_frontends", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr(
        "aws_ip_lookup.trace.default_client_factory",
        lambda target: (lambda service, region: None),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.trace.find_load_balancer_by_name",
        lambda factory, region, name, kind: None,
    )

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        return Inventory(
            generated_at="",
            records=[
                IpRecord(
                    ip="203.0.113.10",
                    scope="public",
                    account_id="111122223333",
                    account_label="prod",
                    region="us-west-2",
                    resource_type="eni",
                    resource_id="eni-0alb",
                    description="ELB app/jenkins/e79a6b65a7bf0a20",
                    security_groups=("sg-0alb (default)",),
                )
            ],
        )

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)

    result = trace_url(
        "https://app.example.com/",
        [AccountTarget(label="prod", profile="prod")],
    )
    assert result["frontends"] == []
    assert result["ip_matches"][0]["resource_id"] == "eni-0alb"


def test_trace_url_skips_ip_scan_when_frontend_found(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.dnsresolve import DnsResult
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.trace.resolve_dns",
        lambda host, resolver=None: DnsResult(
            host=host,
            chain=[host, "jenkins-123.elb.us-west-2.amazonaws.com"],
            ipv4=["203.0.113.10", "203.0.113.11"],
            ipv6=[],
        ),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.trace.find_frontends",
        lambda *args, **kwargs: (
            [
                {
                    "kind": "application",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "us-west-2",
                    "id": "arn:alb",
                    "name": "jenkins",
                    "dns_name": "jenkins-123.elb.us-west-2.amazonaws.com",
                    "scheme": "internet-facing",
                    "vpc_id": "vpc-1",
                    "security_groups": ["sg-0alb (default)"],
                }
            ],
            [],
        ),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.trace.expand_load_balancer",
        lambda factory, frontend, host, path, port: {"listener": "HTTP:80", "rules": [], "notes": []},
    )
    monkeypatch.setattr(
        "aws_ip_lookup.trace.default_client_factory",
        lambda target: (lambda service, region: None),
    )

    def boom(*args, **kwargs):
        raise AssertionError("trace should not scan resolved IPs after finding a frontend")

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", boom)

    result = trace_url(
        "https://jenkins-123.elb.us-west-2.amazonaws.com/",
        [AccountTarget(label="prod", profile="prod")],
    )
    assert result["frontends"][0]["name"] == "jenkins"
    assert result["ip_matches"] == []
    assert result["dns"]["ipv4"] == ["203.0.113.10", "203.0.113.11"]


def _instance_inventory(ip: str, region: str = "us-west-2"):
    from aws_ip_lookup.models import Inventory, IpRecord

    return Inventory(
        generated_at="",
        records=[
            IpRecord(
                ip=ip,
                scope="public",
                account_id="111122223333",
                account_label="prod",
                region=region,
                resource_type="eni",
                resource_id="eni-0web",
                instance_id="i-0webprod001",
                description="",
                security_groups=("sg-0web (web)",),
            )
        ],
    )


def test_trace_url_skips_frontend_lookup_for_ip_input(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.trace import trace_url

    def boom(*args, **kwargs):
        raise AssertionError("trace should not search frontends for an IP input")

    monkeypatch.setattr("aws_ip_lookup.trace.find_frontends", boom)
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.live_lookup",
        lambda query, targets, regions=None, workers=12, client_factory_builder=None: _instance_inventory(query.text),
    )
    monkeypatch.setattr("aws_ip_lookup.ip_lookup.load_aws_ranges", lambda: {}, raising=False)
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.classify_aws_ip",
        lambda ip, ranges: [],
        raising=False,
    )

    result = trace_url("54.69.236.41", [AccountTarget(label="prod", profile="prod")])
    assert result["frontends"] == []
    assert result["ip_matches"][0]["instance_id"] == "i-0webprod001"
    assert result["dns"]["ipv4"] == ["54.69.236.41"]


def test_trace_url_uses_aws_range_region_for_public_ip(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.dnsresolve import DnsResult
    from aws_ip_lookup.models import Inventory
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.trace.resolve_dns",
        lambda host, resolver=None: DnsResult(host=host, chain=[host], ipv4=["203.0.113.20"], ipv6=[]),
    )
    monkeypatch.setattr("aws_ip_lookup.trace.find_frontends", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr("aws_ip_lookup.ip_lookup.load_aws_ranges", lambda: {"prefixes": []}, raising=False)
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.classify_aws_ip",
        lambda ip, ranges: [type("Hint", (), {"region": "us-west-2"})()],
        raising=False,
    )

    seen: list[list[str] | None] = []

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        seen.append(regions)
        if regions == ["us-west-2"]:
            return _instance_inventory(query.text)
        return Inventory(generated_at="", records=[])

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)

    result = trace_url("https://app.example.com/", [AccountTarget(label="prod", profile="prod")])
    assert seen == [["us-west-2"]]
    assert result["ip_matches"][0]["region"] == "us-west-2"


def test_trace_url_falls_back_when_hinted_region_misses(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.dnsresolve import DnsResult
    from aws_ip_lookup.models import Inventory
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.trace.resolve_dns",
        lambda host, resolver=None: DnsResult(host=host, chain=[host], ipv4=["203.0.113.20"], ipv6=[]),
    )
    monkeypatch.setattr("aws_ip_lookup.trace.find_frontends", lambda *args, **kwargs: ([], []))
    monkeypatch.setattr("aws_ip_lookup.ip_lookup.load_aws_ranges", lambda: {"prefixes": []}, raising=False)
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.classify_aws_ip",
        lambda ip, ranges: [type("Hint", (), {"region": "us-west-2"})()],
        raising=False,
    )
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.default_client_factory",
        lambda target: (lambda service, region: None),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.list_enabled_regions",
        lambda factory: ["us-east-1", "us-west-2"],
        raising=False,
    )

    seen: list[list[str] | None] = []

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        seen.append(regions)
        if regions == ["us-east-1"]:
            return _instance_inventory(query.text, region="us-east-1")
        return Inventory(generated_at="", records=[])

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)

    result = trace_url("https://app.example.com/", [AccountTarget(label="prod", profile="prod")])
    assert seen == [["us-west-2"], ["us-east-1"]]
    assert result["ip_matches"][0]["region"] == "us-east-1"


def test_trace_url_private_ip_does_not_use_range_region(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.models import Inventory
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.trace.find_frontends",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("no frontend lookup")),
    )
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.load_aws_ranges",
        lambda: (_ for _ in ()).throw(AssertionError("private IP should not use range hints")),
        raising=False,
    )

    seen: list[list[str] | None] = []

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        seen.append(regions)
        return Inventory(generated_at="", records=[])

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)

    trace_url("10.20.1.15", [AccountTarget(label="prod", profile="prod")])
    assert seen == [None]


def test_trace_url_honors_explicit_regions_over_range_hint(monkeypatch):
    from aws_ip_lookup.aws_scan import AccountTarget
    from aws_ip_lookup.models import Inventory
    from aws_ip_lookup.trace import trace_url

    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.load_aws_ranges",
        lambda: (_ for _ in ()).throw(AssertionError("explicit regions should skip range hints")),
        raising=False,
    )

    seen: list[list[str] | None] = []

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        seen.append(regions)
        return Inventory(generated_at="", records=[])

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)

    trace_url(
        "54.69.236.41",
        [AccountTarget(label="prod", profile="prod")],
        regions=["eu-west-1"],
    )
    assert seen == [["eu-west-1"]]
