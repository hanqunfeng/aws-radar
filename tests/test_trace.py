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
                        "rules": [{"priority": "10", "conditions": ["path-pattern"], "actions": ["forward"]}],
                        "selected_targets": [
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
