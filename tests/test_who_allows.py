import ipaddress

from aws_ip_lookup.models import IpRecord
from aws_ip_lookup.sg_audit import SecurityGroupFinding
from aws_ip_lookup.stale import stale_host_rules
from aws_ip_lookup.who_allows import _match_reasons, classify_subject


def test_classify_subject():
    assert classify_subject("203.0.113.10") == "ip"
    assert classify_subject("i-0webprod001") == "instance"
    assert classify_subject("my-alb-123.elb.ap-northeast-1.amazonaws.com") == "elb"


def test_rule_matches_cidr_and_referenced_group():
    ips = [ipaddress.ip_address("10.20.1.15")]
    cidr_rule = {"IpRanges": [{"CidrIp": "10.20.1.15/32"}], "UserIdGroupPairs": []}
    group_rule = {"IpRanges": [], "UserIdGroupPairs": [{"GroupId": "sg-web"}]}
    other_rule = {"IpRanges": [{"CidrIp": "10.20.1.16/32"}], "UserIdGroupPairs": []}
    assert _match_reasons(cidr_rule, ips, {"sg-web"}) == ["网段 10.20.1.15/32"]
    assert _match_reasons(group_rule, ips, {"sg-web"}) == ["引用安全组 sg-web"]
    assert _match_reasons(other_rule, ips, {"sg-web"}) == []


def test_stale_host_rules_keep_only_unmatched_single_ips():
    matched = SecurityGroupFinding(
        account_label="prod",
        account_id="111122223333",
        region="ap-northeast-1",
        group_id="sg-1",
        group_name="web",
        direction="入站",
        protocol="tcp",
        from_port="443",
        to_port="443",
        cidr="203.0.113.10/32",
        matches=[
            IpRecord(
                ip="203.0.113.10",
                scope="public",
                account_id="111122223333",
                account_label="prod",
                region="ap-northeast-1",
                resource_type="eni",
                resource_id="eni-1",
            )
        ],
    )
    stale = SecurityGroupFinding(
        account_label="prod",
        account_id="111122223333",
        region="ap-northeast-1",
        group_id="sg-1",
        group_name="web",
        direction="入站",
        protocol="tcp",
        from_port="443",
        to_port="443",
        cidr="198.51.100.8/32",
        matches=[],
    )
    office = SecurityGroupFinding(
        account_label="prod",
        account_id="111122223333",
        region="ap-northeast-1",
        group_id="sg-1",
        group_name="web",
        direction="入站",
        protocol="tcp",
        from_port="443",
        to_port="443",
        cidr="10.0.0.0/8",
        matches=[],
    )
    result = stale_host_rules([matched, stale, office])
    assert [item.cidr for item in result] == ["198.51.100.8/32"]

    from aws_ip_lookup.iputil import parse_query

    allowed = stale_host_rules([stale], allowlist=[parse_query("198.51.100.0/24").network])
    assert allowed == []
