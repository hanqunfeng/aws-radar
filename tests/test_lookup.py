import json
from pathlib import Path

from aws_ip_lookup.aws_scan import search_inventory
from aws_ip_lookup.cli import main
from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.models import Inventory
from aws_ip_lookup.ranges import classify_aws_ip
from aws_ip_lookup.report import format_lookup

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample-inventory.json"


def load_sample() -> Inventory:
    return Inventory.from_dict(json.loads(SAMPLE.read_text(encoding="utf-8")))


def test_parse_ip_and_host_cidr():
    assert parse_query("203.0.113.10").text == "203.0.113.10"
    assert parse_query("203.0.113.10/32").exact is True
    assert parse_query("10.20.1.0/24").exact is False


def test_inventory_finds_account_and_region():
    inventory = load_sample()
    matches = search_inventory(inventory, parse_query("203.0.113.10"))
    assert len(matches) == 1
    assert matches[0].account_id == "111122223333"
    assert matches[0].region == "ap-northeast-1"
    assert matches[0].name == "web-prod-1"


def test_private_ip_and_cidr_search():
    inventory = load_sample()
    private = search_inventory(inventory, parse_query("10.20.1.15"))
    assert private[0].account_label == "prod"
    cidr = search_inventory(inventory, parse_query("10.20.1.0/24"))
    assert {item.ip for item in cidr} == {"10.20.1.15"}


def test_aws_range_hint_does_not_claim_account():
    hints = classify_aws_ip(
        "203.0.113.10",
        {
            "prefixes": [
                {
                    "ip_prefix": "203.0.113.0/24",
                    "region": "ap-northeast-1",
                    "service": "EC2",
                    "network_border_group": "ap-northeast-1",
                },
                {
                    "ip_prefix": "198.51.100.0/24",
                    "region": "us-east-1",
                    "service": "EC2",
                    "network_border_group": "us-east-1",
                },
            ]
        },
    )
    assert len(hints) == 1
    assert hints[0].region == "ap-northeast-1"
    text = format_lookup(parse_query("203.0.113.10"), [], load_sample(), hints)
    assert "账号归属以你账号里的查询结果为准" in text


def test_cli_lookup_from_inventory(capsys):
    code = main(
        [
            "lookup",
            "198.51.100.20",
            "--inventory",
            str(SAMPLE),
            "--no-ranges",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "444455556666" in captured.out
    assert "ap-southeast-1" in captured.out
    assert "nat_gateway" in captured.out


def test_cli_lookup_shows_security_groups(capsys):
    code = main(["lookup", "203.0.113.10", "--inventory", str(SAMPLE), "--no-ranges"])
    captured = capsys.readouterr()
    assert code == 0
    assert "sg-0webprod (web)" in captured.out
    assert "机型: t3.medium" in captured.out
    assert "公网地址: 弹性 IP" in captured.out


def test_cli_lookup_missing_ip(capsys):
    code = main(["lookup", "192.0.2.8", "--inventory", str(SAMPLE), "--no-ranges"])
    captured = capsys.readouterr()
    assert code == 1
    assert "没有找到这个 IP" in captured.out
