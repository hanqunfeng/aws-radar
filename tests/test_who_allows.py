import ipaddress

from pathlib import Path

from aws_ip_lookup.cli import main
from aws_ip_lookup.models import IpRecord
from aws_ip_lookup.sg_audit import SecurityGroupFinding
from aws_ip_lookup.snapshot import load_snapshot
from aws_ip_lookup.snapshot_query import who_allows_from_snapshot
from aws_ip_lookup.stale import stale_host_rules
from aws_ip_lookup.who_allows import _match_reasons, classify_subject

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "complete-snapshot.json"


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


def test_who_allows_from_snapshot_finds_referenced_group_rule():
    result = who_allows_from_snapshot("i-0webprod001", load_snapshot(str(FIXTURE)))
    assert any(rule["group_id"] == "sg-0webprod" and "引用安全组 sg-0webprod" in rule["reasons"] for rule in result["rules"])


def test_cli_who_allows_inventory_json_keeps_live_fields(capsys):
    code = main(["who-allows", "203.0.113.10", "--inventory", str(FIXTURE), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    assert '"subject": "203.0.113.10"' in captured.out
    assert '"kind": "ip"' in captured.out
    assert '"rules"' in captured.out
    assert '"security_groups"' in captured.out
    assert '"resources"' in captured.out
    assert '"issues"' in captured.out
