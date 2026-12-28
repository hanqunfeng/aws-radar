from pathlib import Path

from aws_ip_lookup.aws_scan import search_inventory
from aws_ip_lookup.cli import main
from aws_ip_lookup.iputil import parse_query
from aws_ip_lookup.models import Inventory
from aws_ip_lookup.ranges import classify_aws_ip
from aws_ip_lookup.report import format_lookup
from aws_ip_lookup.snapshot import load_snapshot, snapshot_inventory

SAMPLE = Path(__file__).resolve().parents[1] / "examples" / "sample-inventory.json"


def load_sample() -> Inventory:
    return snapshot_inventory(load_snapshot(str(SAMPLE)))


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


def test_cli_lookup_rejects_old_inventory(tmp_path, capsys):
    path = tmp_path / "old.json"
    path.write_text('{"generated_at":"","records":[]}', encoding="utf-8")
    code = main(["lookup", "203.0.113.10", "--inventory", str(path), "--no-ranges"])
    captured = capsys.readouterr()
    assert code == 2
    assert "请重新执行 aws-radar inventory 生成完整快照" in captured.err


def test_cli_lookup_inventory_ignores_scan_filters(capsys):
    code = main(
        [
            "lookup",
            "198.51.100.20",
            "--inventory",
            str(SAMPLE),
            "--profiles",
            "prod",
            "--regions",
            "ap-northeast-1",
            "--accounts",
            "111122223333",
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
    assert "私网 IP: 10.20.1.15" in captured.out
    assert "公网 IP: 203.0.113.10（弹性 IP，eipalloc-0webprod）" in captured.out


def _lookup_record_block(output: str) -> str:
    start = output.index("1. 账号")
    end = output.find("\n\n", start)
    return output[start:] if end == -1 else output[start:end]


def test_public_and_private_lookup_share_the_same_address_lines(capsys):
    public = main(["lookup", "203.0.113.10", "--inventory", str(SAMPLE), "--no-ranges"])
    public_out = capsys.readouterr().out
    private = main(["lookup", "10.20.1.15", "--inventory", str(SAMPLE), "--no-ranges"])
    private_out = capsys.readouterr().out

    assert public == 0
    assert private == 0
    public_block = _lookup_record_block(public_out)
    private_block = _lookup_record_block(private_out)
    for line in (
        "私网 IP: 10.20.1.15",
        "公网 IP: 203.0.113.10（弹性 IP，eipalloc-0webprod）",
        "机型: t3.medium",
        "VPC: vpc-0prodTokyo",
        "安全组: sg-0webprod (web)",
    ):
        assert line in public_block
        assert line in private_block
    assert "对应私网 IP:" not in public_out
    assert "公网地址:" not in public_out
    assert "公网地址:" not in private_out


def test_private_lookup_without_public_ip_omits_public_line():
    inventory = Inventory.from_dict(
        {
            "generated_at": "2026-12-26T02:00:00+00:00",
            "records": [
                {
                    "ip": "10.20.9.9",
                    "scope": "private",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "resource_type": "eni",
                    "resource_id": "eni-private-only",
                    "private_ip": "10.20.9.9",
                    "vpc_id": "vpc-0prodTokyo",
                }
            ],
        }
    )
    text = format_lookup(parse_query("10.20.9.9"), inventory.records, inventory, [], show_ranges=False)
    assert "私网 IP: 10.20.9.9" in text
    assert "公网 IP:" not in text


def test_cli_lookup_missing_ip(capsys):
    code = main(["lookup", "192.0.2.8", "--inventory", str(SAMPLE), "--no-ranges"])
    captured = capsys.readouterr()
    assert code == 1
    assert "没有找到这个 IP" in captured.out


def _live_inventory(ip: str, region: str = "us-west-2") -> Inventory:
    return Inventory.from_dict(
        {
            "generated_at": "",
            "records": [
                {
                    "ip": ip,
                    "scope": "public",
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": region,
                    "resource_type": "eni",
                    "resource_id": "eni-0web",
                    "instance_id": "i-0webprod001",
                }
            ],
        }
    )


def test_cli_lookup_uses_aws_range_region_for_public_ip(monkeypatch, capsys):
    from aws_ip_lookup.aws_scan import AccountTarget

    monkeypatch.setattr(
        "aws_ip_lookup.cli._targets_from_args",
        lambda args: [AccountTarget(label="prod", profile="prod")],
    )
    from aws_ip_lookup.ranges import AwsRangeHint

    monkeypatch.setattr("aws_ip_lookup.cli.load_aws_ranges", lambda: {"prefixes": []})
    monkeypatch.setattr(
        "aws_ip_lookup.cli.classify_aws_ip",
        lambda ip, ranges: [
            AwsRangeHint(
                prefix="203.0.113.0/24",
                region="us-west-2",
                service="EC2",
                network_border_group="us-west-2",
            )
        ],
    )

    seen: list[list[str] | None] = []

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        seen.append(regions)
        if regions == ["us-west-2"]:
            return _live_inventory(query.text)
        return Inventory(generated_at="", records=[])

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)
    monkeypatch.setattr("aws_ip_lookup.ip_lookup.load_aws_ranges", lambda: {"prefixes": []})
    monkeypatch.setattr(
        "aws_ip_lookup.ip_lookup.classify_aws_ip",
        lambda ip, ranges: [
            AwsRangeHint(
                prefix="203.0.113.0/24",
                region="us-west-2",
                service="EC2",
                network_border_group="us-west-2",
            )
        ],
    )

    code = main(["lookup", "203.0.113.20", "--profiles", "prod"])
    captured = capsys.readouterr()
    assert code == 0
    assert seen == [["us-west-2"]]
    assert "i-0webprod001" in captured.out


def test_cli_lookup_no_ranges_scans_without_region_hint(monkeypatch, capsys):
    from aws_ip_lookup.aws_scan import AccountTarget

    monkeypatch.setattr(
        "aws_ip_lookup.cli._targets_from_args",
        lambda args: [AccountTarget(label="prod", profile="prod")],
    )
    monkeypatch.setattr(
        "aws_ip_lookup.cli.classify_aws_ip",
        lambda ip, ranges: (_ for _ in ()).throw(AssertionError("no-ranges should skip hints")),
    )

    seen: list[list[str] | None] = []

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        seen.append(regions)
        return _live_inventory(query.text)

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)

    code = main(["lookup", "203.0.113.20", "--profiles", "prod", "--no-ranges"])
    capsys.readouterr()
    assert code == 0
    assert seen == [None]
