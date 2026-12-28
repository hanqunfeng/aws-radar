import json
from pathlib import Path

import pytest

from aws_ip_lookup.cli import main
from aws_ip_lookup.snapshot import Snapshot, load_snapshot, merge_snapshots, snapshot_inventory

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "complete-snapshot.json"

EMPTY_BLOCKS = {
    "generated_at": "2026-12-26T02:00:00+00:00",
    "accounts": [],
    "scanned": [],
    "issues": [],
    "ips": [],
    "instances": [],
    "load_balancers": [],
    "frontends": [],
    "security_groups": [],
    "endpoints": [],
}


def _ip(ip: str, account_id: str, account_label: str, profile: str, region: str) -> dict:
    return {
        "ip": ip,
        "scope": "public",
        "account_id": account_id,
        "account_label": account_label,
        "region": region,
        "resource_type": "eni",
        "resource_id": f"eni-{ip.replace('.', '')}",
        "profile": profile,
    }


def _account(account_id: str, account_label: str, profile: str, generated_at: str) -> dict:
    return {
        "account_id": account_id,
        "account_label": account_label,
        "profile": profile,
        "generated_at": generated_at,
    }


def _write_snapshot(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def test_load_complete_snapshot_reads_ips():
    snapshot = load_snapshot(str(FIXTURE))
    assert snapshot.ips[0].ip == "203.0.113.10"
    assert "records" not in snapshot.to_dict()


def test_old_records_inventory_is_rejected():
    with pytest.raises(ValueError, match="请重新执行 aws-radar inventory 生成完整快照"):
        Snapshot.from_dict({"generated_at": "", "records": []})


def test_missing_snapshot_keys_are_rejected():
    with pytest.raises(ValueError, match="请重新执行 aws-radar inventory 生成完整快照"):
        Snapshot.from_dict({"generated_at": "", "ips": []})


def test_snapshot_inventory_puts_ips_into_records():
    snapshot = load_snapshot(str(FIXTURE))
    inventory = snapshot_inventory(snapshot)
    assert inventory.records[0].ip == "203.0.113.10"
    assert inventory.generated_at == snapshot.generated_at
    assert [item.ip for item in inventory.records] == [item.ip for item in snapshot.ips]


def test_merge_keeps_newer_account_snapshot():
    old_ip = _ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")
    new_ip = _ip("203.0.113.99", "111122223333", "prod", "prod", "ap-northeast-1")
    older = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-27T00:00:00+00:00")],
            "ips": [old_ip],
        }
    )
    newer = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-28T00:00:00+00:00")],
            "ips": [new_ip],
        }
    )
    merged = merge_snapshots([older, newer], "2026-12-28T06:00:00+00:00")
    assert [item.ip for item in merged.ips] == [new_ip["ip"]]
    assert merged.generated_at == "2026-12-28T06:00:00+00:00"


def test_merge_same_timestamp_keeps_later_file():
    first_ip = _ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")
    second_ip = _ip("203.0.113.20", "111122223333", "prod", "prod", "ap-northeast-1")
    same_time = "2026-12-28T00:00:00+00:00"
    first = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", same_time)],
            "ips": [first_ip],
        }
    )
    second = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", same_time)],
            "ips": [second_ip],
        }
    )
    merged = merge_snapshots([first, second], "2026-12-28T06:00:00+00:00")
    assert [item.ip for item in merged.ips] == [second_ip["ip"]]


def test_merge_keeps_newer_when_older_file_comes_later():
    old_ip = _ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")
    new_ip = _ip("203.0.113.99", "111122223333", "prod", "prod", "ap-northeast-1")
    newer = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-28T00:00:00+00:00")],
            "ips": [new_ip],
        }
    )
    older = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-27T00:00:00+00:00")],
            "ips": [old_ip],
        }
    )
    merged = merge_snapshots([newer, older], "2026-12-28T06:00:00+00:00")
    assert [item.ip for item in merged.ips] == [new_ip["ip"]]


def test_merge_combines_different_accounts():
    prod_ip = _ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")
    shared_ip = _ip("198.51.100.20", "444455556666", "shared", "shared", "ap-southeast-1")
    prod = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-27T00:00:00+00:00")],
            "ips": [prod_ip],
        }
    )
    shared = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("444455556666", "shared", "shared", "2026-12-28T00:00:00+00:00")],
            "ips": [shared_ip],
        }
    )
    merged = merge_snapshots([prod, shared], "2026-12-28T06:00:00+00:00")
    assert [item["account_id"] for item in merged.accounts] == ["111122223333", "444455556666"]
    assert [item.ip for item in merged.ips] == [prod_ip["ip"], shared_ip["ip"]]


def test_merge_replaces_account_blocks_as_a_whole():
    older = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-27T00:00:00+00:00")],
            "scanned": [
                {
                    "account_label": "prod",
                    "account_id": "111122223333",
                    "region": "ap-northeast-1",
                    "profile": "prod",
                }
            ],
            "issues": [{"account_label": "prod", "region": "ap-northeast-1", "message": "old issue"}],
            "ips": [_ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")],
            "instances": [{"account_id": "111122223333", "instance_id": "i-old"}],
            "load_balancers": [{"account_id": "111122223333", "id": "old-alb"}],
            "frontends": [{"account_id": "111122223333", "id": "old-cf"}],
            "security_groups": [{"account_id": "111122223333", "group_id": "sg-old"}],
            "endpoints": [{"account_id": "111122223333", "name": "old-db"}],
        }
    )
    newer = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-28T00:00:00+00:00")],
            "scanned": [
                {
                    "account_label": "prod",
                    "account_id": "111122223333",
                    "region": "us-west-2",
                    "profile": "prod",
                }
            ],
            "issues": [{"account_label": "prod", "region": "us-west-2", "message": "new issue"}],
            "ips": [_ip("203.0.113.99", "111122223333", "prod", "prod", "us-west-2")],
            "instances": [{"account_id": "111122223333", "instance_id": "i-new"}],
            "load_balancers": [{"account_id": "111122223333", "id": "new-alb"}],
            "frontends": [{"account_id": "111122223333", "id": "new-cf"}],
            "security_groups": [{"account_id": "111122223333", "group_id": "sg-new"}],
            "endpoints": [{"account_id": "111122223333", "name": "new-db"}],
        }
    )
    merged = merge_snapshots([older, newer], "2026-12-28T06:00:00+00:00")
    assert [item["region"] for item in merged.scanned] == ["us-west-2"]
    assert [item.message for item in merged.issues] == ["new issue"]
    assert [item.ip for item in merged.ips] == ["203.0.113.99"]
    assert [item["instance_id"] for item in merged.instances] == ["i-new"]
    assert [item["id"] for item in merged.load_balancers] == ["new-alb"]
    assert [item["id"] for item in merged.frontends] == ["new-cf"]
    assert [item["group_id"] for item in merged.security_groups] == ["sg-new"]
    assert [item["name"] for item in merged.endpoints] == ["new-db"]
    assert merged.accounts[0]["generated_at"] == "2026-12-28T00:00:00+00:00"


def test_merge_keeps_failed_account_issues_without_accounts_entry():
    failed = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [],
            "issues": [
                {
                    "account_id": "444455556666",
                    "account_label": "broken",
                    "region": "-",
                    "message": "Unable to locate credentials",
                }
            ],
        }
    )
    success = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-28T00:00:00+00:00")],
            "ips": [_ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")],
        }
    )
    merged = merge_snapshots([failed, success], "2026-12-28T06:00:00+00:00")
    assert [item.message for item in merged.issues] == ["Unable to locate credentials"]
    assert [item.account_id for item in merged.issues] == ["444455556666"]
    assert [item.account_label for item in merged.issues] == ["broken"]
    assert [item["account_id"] for item in merged.accounts] == ["111122223333"]
    assert [item.ip for item in merged.ips] == ["203.0.113.10"]


def test_merge_replaces_only_matching_account_issues_when_labels_are_shared():
    older = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [
                _account("111122223333", "prod", "prod-a", "2026-12-27T00:00:00+00:00"),
                _account("444455556666", "prod", "prod-b", "2026-12-27T00:00:00+00:00"),
            ],
            "issues": [
                {
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "ap-northeast-1",
                    "message": "old issue for first account",
                },
                {
                    "account_id": "444455556666",
                    "account_label": "prod",
                    "region": "ap-southeast-1",
                    "message": "keep issue for second account",
                },
            ],
        }
    )
    newer = Snapshot.from_dict(
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod-a", "2026-12-28T00:00:00+00:00")],
            "issues": [
                {
                    "account_id": "111122223333",
                    "account_label": "prod",
                    "region": "us-west-2",
                    "message": "new issue for first account",
                }
            ],
        }
    )
    merged = merge_snapshots([older, newer], "2026-12-28T06:00:00+00:00")
    assert [item.message for item in merged.issues] == [
        "new issue for first account",
        "keep issue for second account",
    ]
    issue_dicts = merged.to_dict()["issues"]
    assert [item["account_id"] for item in issue_dicts] == ["111122223333", "444455556666"]
    assert all(set(item) >= {"account_label", "region", "message"} for item in issue_dicts)


def test_cli_merge_inventory_writes_merged_file(tmp_path):
    first_path = tmp_path / "a.json"
    second_path = tmp_path / "b.json"
    output_path = tmp_path / "out.json"
    _write_snapshot(
        first_path,
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-27T00:00:00+00:00")],
            "ips": [_ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")],
        },
    )
    _write_snapshot(
        second_path,
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("444455556666", "shared", "shared", "2026-12-28T00:00:00+00:00")],
            "ips": [_ip("198.51.100.20", "444455556666", "shared", "shared", "ap-southeast-1")],
        },
    )
    code = main(["merge-inventory", str(first_path), str(second_path), "-o", str(output_path)])
    assert code == 0
    merged = load_snapshot(str(output_path))
    assert [item["account_id"] for item in merged.accounts] == ["111122223333", "444455556666"]
    assert [item.ip for item in merged.ips] == ["203.0.113.10", "198.51.100.20"]
    assert "records" not in merged.to_dict()


def test_cli_merge_inventory_rejects_old_inventory(tmp_path, capsys):
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    output_path = tmp_path / "out.json"
    old_path.write_text('{"generated_at":"","records":[]}', encoding="utf-8")
    _write_snapshot(
        new_path,
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-28T00:00:00+00:00")],
        },
    )
    code = main(["merge-inventory", str(old_path), str(new_path), "-o", str(output_path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "请重新执行 aws-radar inventory 生成完整快照" in captured.err
    assert not output_path.exists()


def test_cli_merge_inventory_does_not_create_aws_client(tmp_path, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("merge-inventory must not create AWS clients")

    monkeypatch.setattr("aws_ip_lookup.aws_scan.default_client_factory", boom)
    monkeypatch.setattr("aws_ip_lookup.aws_scan.build_targets", boom)
    first_path = tmp_path / "a.json"
    second_path = tmp_path / "b.json"
    output_path = tmp_path / "out.json"
    _write_snapshot(
        first_path,
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-27T00:00:00+00:00")],
            "ips": [_ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")],
        },
    )
    _write_snapshot(
        second_path,
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("444455556666", "shared", "shared", "2026-12-28T00:00:00+00:00")],
            "ips": [_ip("198.51.100.20", "444455556666", "shared", "shared", "ap-southeast-1")],
        },
    )
    code = main(["merge-inventory", str(first_path), str(second_path), "-o", str(output_path)])
    assert code == 0
    assert output_path.exists()


def test_cli_merge_inventory_default_output_is_inventory_json(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    first_path = tmp_path / "a.json"
    second_path = tmp_path / "b.json"
    _write_snapshot(
        first_path,
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("111122223333", "prod", "prod", "2026-12-27T00:00:00+00:00")],
            "ips": [_ip("203.0.113.10", "111122223333", "prod", "prod", "ap-northeast-1")],
        },
    )
    _write_snapshot(
        second_path,
        {
            **EMPTY_BLOCKS,
            "accounts": [_account("444455556666", "shared", "shared", "2026-12-28T00:00:00+00:00")],
            "ips": [_ip("198.51.100.20", "444455556666", "shared", "shared", "ap-southeast-1")],
        },
    )
    code = main(["merge-inventory", str(first_path), str(second_path)])
    assert code == 0
    merged = load_snapshot(str(tmp_path / "inventory.json"))
    assert [item.ip for item in merged.ips] == ["203.0.113.10", "198.51.100.20"]
