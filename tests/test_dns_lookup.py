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
                                "rules": [{"priority": "default", "conditions": [], "actions": ["forward"]}],
                                "selected_targets": [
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
                                "notes": [],
                            }
                        ]
                    },
                }
            ],
            "ip_matches": [],
            "issues": [],
        }
    )
    assert "111122223333" in text
    assert "ap-northeast-1" in text
    assert "i-0webprod001" in text
    assert "sg-0alb (alb-web)" in text
    assert "sg-0webprod (web)" in text
