import json
from pathlib import Path

from aws_ip_lookup.cli import main
from aws_ip_lookup.snapshot import load_snapshot
from aws_ip_lookup.snapshot_query import (
    audit_security_groups_from_snapshot,
    filter_snapshot,
    lookup_elb_from_snapshot,
    lookup_endpoint_from_snapshot,
    lookup_instance_from_snapshot,
    sg_users_from_snapshot,
    trace_from_snapshot,
    who_allows_from_snapshot,
)

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "complete-snapshot.json"
snapshot = load_snapshot(str(FIXTURE))
merged_two_accounts = snapshot


def boom(*_args, **_kwargs):
    raise AssertionError("offline query should not create AWS clients")


def empty_resolver(_name: str, _record_type: str) -> list[str]:
    return []


def test_lb_from_snapshot_expands_listeners():
    result = lookup_elb_from_snapshot("web-alb.elb.us-west-2.elb.amazonaws.com", snapshot)
    assert result["load_balancers"][0]["backend"]["listeners"]


def test_trace_from_snapshot_matches_cloudfront_alias_with_region_filter():
    result = trace_from_snapshot("https://app.example.com/", filter_snapshot(snapshot, regions=["us-west-2"]))
    assert result["frontends"][0]["kind"] == "cloudfront"


def test_trace_from_snapshot_matches_accelerator_dualstack():
    result = trace_from_snapshot("https://dualstack.example.awsglobalaccelerator.com/", snapshot)
    assert result["frontends"][0]["kind"] == "globalaccelerator"


def test_offline_lb_does_not_create_aws_client(monkeypatch):
    monkeypatch.setattr("aws_ip_lookup.dns_lookup.default_client_factory", boom)
    code = main(["lb", "web-alb.elb.us-west-2.elb.amazonaws.com", "--inventory", str(FIXTURE)])
    assert code == 0


def test_filter_snapshot_keeps_global_frontends_when_regions_set():
    filtered = filter_snapshot(snapshot, regions=["us-west-2"])
    kinds = {item["kind"] for item in filtered.frontends}
    assert "cloudfront" in kinds
    assert "globalaccelerator" in kinds
    assert all(item["region"] in {"us-west-2", "global"} for item in filtered.frontends)
    assert all(item.region in {"us-west-2", "global"} for item in filtered.issues)


def test_filter_snapshot_without_account_args_keeps_all_accounts():
    filtered = filter_snapshot(snapshot)
    assert {item["account_id"] for item in filtered.accounts} == {"111122223333", "444455556666"}
    assert {record.account_id for record in filtered.ips} == {"111122223333", "444455556666"}


def test_filter_snapshot_profiles_match_label_or_profile():
    filtered = filter_snapshot(snapshot, profiles=["shared"])
    assert {item["account_id"] for item in filtered.accounts} == {"444455556666"}
    assert all(record.account_label == "shared" for record in filtered.ips)
    assert filtered.load_balancers == []


def test_lb_from_snapshot_formats_saved_listener_rules():
    result = lookup_elb_from_snapshot(
        "web-alb.elb.us-west-2.elb.amazonaws.com",
        snapshot,
        resolver=empty_resolver,
    )
    listener = result["load_balancers"][0]["backend"]["listeners"][0]
    assert listener["listener"] == "HTTPS:443"
    assert listener["rules"][0]["conditions"] == ["path-pattern /api/*"]
    assert listener["rules"][0]["actions"] == ["forward web"]
    assert listener["rules"][0]["targets"][0]["id"] == "i-0webwest001"
    assert "match_names" not in result["load_balancers"][0]
    assert "listeners" not in result["load_balancers"][0]


def test_trace_from_snapshot_selects_path_rule():
    result = trace_from_snapshot(
        "https://web-alb.elb.us-west-2.elb.amazonaws.com/api/orders",
        snapshot,
        resolver=empty_resolver,
    )
    backend = result["frontends"][0]["backend"]
    assert result["frontends"][0]["kind"] == "application"
    assert backend["listener"] == "HTTPS:443"
    assert backend["used_default"] is False
    assert backend["rules"][0]["targets"][0]["id"] == "i-0webwest001"


def test_trace_from_snapshot_matches_api_gateway_cloudfront_domain():
    result = trace_from_snapshot(
        "https://d-xyz.cloudfront.net/",
        snapshot,
        resolver=empty_resolver,
    )
    assert result["frontends"][0]["kind"] == "apigateway"


def test_trace_from_snapshot_ip_input_skips_frontends_and_looks_up_ips():
    result = trace_from_snapshot("203.0.113.60", snapshot, resolver=empty_resolver)
    assert result["url"]["is_ip"] is True
    assert result["frontends"] == []
    assert result["ip_matches"][0]["instance_id"] == "i-0webwest001"


def test_trace_from_snapshot_recovers_load_balancer_from_eni_description():
    result = trace_from_snapshot("203.0.113.50", snapshot, resolver=empty_resolver)
    recovered = [item for item in result["frontends"] if item.get("kind") == "application"]
    assert recovered
    assert recovered[0]["name"] == "web-alb"
    assert recovered[0]["backend"]["listener"] == "HTTPS:443"
    assert recovered[0]["matched_by"] == "解析 IP 203.0.113.50"
    assert result["ip_matches"] == []
    live_recovered_keys = {
        "kind",
        "region",
        "id",
        "name",
        "dns_name",
        "scheme",
        "vpc_id",
        "security_groups",
        "account_id",
        "account_label",
        "backend",
        "matched_by",
    }
    assert set(recovered[0]) == live_recovered_keys


def test_cli_trace_inventory_filters_out_of_scope_issues(monkeypatch, capsys):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    monkeypatch.setattr("aws_ip_lookup.trace.default_client_factory", boom)
    code = main(
        [
            "trace",
            "https://app.example.com/",
            "--inventory",
            str(FIXTURE),
            "--regions",
            "us-west-2",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "us-east-1" not in captured.out
    assert "cloudfront list_distributions failed" in captured.out


def test_cli_lb_inventory_rejects_old_snapshot(tmp_path, capsys):
    path = tmp_path / "old.json"
    path.write_text('{"generated_at":"","records":[]}', encoding="utf-8")
    code = main(["lb", "web-alb.elb.us-west-2.elb.amazonaws.com", "--inventory", str(path)])
    captured = capsys.readouterr()
    assert code == 2
    assert "请重新执行 aws-radar inventory 生成完整快照" in captured.err


def test_cli_offline_lb_does_not_call_build_targets(monkeypatch):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    code = main(["lb", "web-alb.elb.us-west-2.elb.amazonaws.com", "--inventory", str(FIXTURE)])
    assert code == 0


def test_offline_lb_still_resolves_dns(monkeypatch):
    seen: list[str] = []

    def fake_resolve(host, resolver=None):
        from aws_ip_lookup.dnsresolve import DnsResult

        seen.append(host)
        return DnsResult(host=host, chain=[host], ipv4=["203.0.113.50"], ipv6=[])

    monkeypatch.setattr("aws_ip_lookup.snapshot_query.resolve_dns", fake_resolve)
    result = lookup_elb_from_snapshot("web-alb.elb.us-west-2.elb.amazonaws.com", snapshot)
    assert seen == ["web-alb.elb.us-west-2.elb.amazonaws.com"]
    assert result["dns"]["ipv4"] == ["203.0.113.50"]


def test_audit_from_snapshot_matches_ip_without_aws(monkeypatch):
    monkeypatch.setattr("aws_ip_lookup.sg_audit.default_client_factory", boom)
    code = main(["audit-sg", "--inventory", str(FIXTURE)])
    assert code == 0


def test_who_allows_from_snapshot_finds_cidr_rule():
    result = who_allows_from_snapshot("203.0.113.10", snapshot)
    assert result["rules"]


def test_offline_query_without_profiles_searches_whole_snapshot():
    result = who_allows_from_snapshot("203.0.113.10", merged_two_accounts)
    assert {item["account_id"] for item in result["rules"]} == {"111122223333", "444455556666"}


def test_audit_from_snapshot_uses_unfiltered_ips_and_scoped_groups():
    scoped = filter_snapshot(snapshot, profiles=["shared"])
    findings = audit_security_groups_from_snapshot(scoped, snapshot)
    matched = [item for item in findings if item.cidr == "203.0.113.10/32"]
    assert matched
    assert all(item.account_id == "444455556666" for item in findings)
    assert any(match.account_id == "111122223333" for item in matched for match in item.matches)


def test_audit_from_snapshot_filters_security_groups_by_region():
    scoped = filter_snapshot(snapshot, regions=["ap-northeast-1"])
    findings = audit_security_groups_from_snapshot(scoped, snapshot)
    assert findings
    assert all(item.region == "ap-northeast-1" for item in findings)
    assert all(item.group_id != "sg-alb" for item in findings)


def test_who_allows_from_snapshot_uses_instance_id_from_ips():
    result = who_allows_from_snapshot("i-0webprod001", snapshot)
    assert result["kind"] == "instance"
    assert "203.0.113.10" in result["ips"]
    assert "10.20.1.15" in result["ips"]
    assert "sg-0webprod" in result["security_groups"]
    assert any("引用安全组 sg-0webprod" in rule["reasons"] for rule in result["rules"])


def test_who_allows_from_snapshot_elb_still_resolves_dns(monkeypatch):
    seen: list[str] = []

    def fake_resolve(host, resolver=None):
        from aws_ip_lookup.dnsresolve import DnsResult

        seen.append(host)
        return DnsResult(host=host, chain=[host], ipv4=["203.0.113.50"], ipv6=[])

    monkeypatch.setattr("aws_ip_lookup.snapshot_query.resolve_dns", fake_resolve)
    result = who_allows_from_snapshot("web-alb.elb.us-west-2.elb.amazonaws.com", snapshot)
    assert seen == ["web-alb.elb.us-west-2.elb.amazonaws.com"]
    assert result["kind"] == "elb"
    assert "203.0.113.50" in result["ips"]
    assert result["resources"][0]["name"] == "web-alb"
    assert any("网段 203.0.113.50/32" in rule["reasons"] for rule in result["rules"])


def test_who_allows_from_snapshot_keeps_live_lb_group_label_mismatch():
    result = who_allows_from_snapshot(
        "web-alb.elb.us-west-2.elb.amazonaws.com",
        snapshot,
        resolver=empty_resolver,
    )
    assert result["security_groups"] == ["sg-alb (alb)"]
    assert not any("引用安全组 sg-alb" in rule["reasons"] for rule in result["rules"])


def test_cli_who_allows_inventory_does_not_call_aws(monkeypatch):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    monkeypatch.setattr("aws_ip_lookup.who_allows.default_client_factory", boom)
    code = main(["who-allows", "203.0.113.10", "--inventory", str(FIXTURE)])
    assert code == 0


def test_cli_stale_inventory_does_not_call_aws(monkeypatch, capsys):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    monkeypatch.setattr("aws_ip_lookup.sg_audit.default_client_factory", boom)
    code = main(["stale", "--inventory", str(FIXTURE), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    assert "198.51.100.8/32" in captured.out


def test_cli_audit_inventory_does_not_call_build_targets(monkeypatch):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    code = main(["audit-sg", "--inventory", str(FIXTURE)])
    assert code == 0


def test_cli_audit_inventory_matches_ips_outside_account_scope(monkeypatch, capsys):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    code = main(
        [
            "audit-sg",
            "--inventory",
            str(FIXTURE),
            "--profiles",
            "shared",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    findings = json.loads(captured.out)
    assert code == 0
    assert findings
    assert {item["group_id"] for item in findings} == {"sg-shared"}
    matched = [item for item in findings if item["cidr"] == "203.0.113.10/32"]
    assert matched
    assert any(match["account_id"] == "111122223333" for item in matched for match in item["matches"])


def test_cli_offline_sg_queries_reject_old_snapshot(tmp_path, capsys):
    path = tmp_path / "old.json"
    path.write_text('{"generated_at":"","records":[]}', encoding="utf-8")
    for command in (
        ["audit-sg", "--inventory", str(path)],
        ["stale", "--inventory", str(path)],
        ["who-allows", "203.0.113.10", "--inventory", str(path)],
    ):
        code = main(command)
        captured = capsys.readouterr()
        assert code == 2
        assert "请重新执行 aws-radar inventory 生成完整快照" in captured.err


def test_instance_from_snapshot_returns_subnet_and_state():
    result = lookup_instance_from_snapshot("i-0webprod001", "prod", "ap-northeast-1", snapshot)
    assert result["subnet_id"] == "subnet-1"
    assert result["state"] == "running"


def test_endpoint_from_snapshot_matches_reader_endpoint():
    result = lookup_endpoint_from_snapshot("mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com", snapshot)
    assert result["matches"][0]["role"] == "reader"


def test_instance_from_snapshot_keeps_live_fields():
    result = lookup_instance_from_snapshot("i-0webprod001", "prod", "ap-northeast-1", snapshot)
    assert result == {
        "account_id": "111122223333",
        "profile": "prod",
        "region": "ap-northeast-1",
        "instance_id": "i-0webprod001",
        "name": "web-prod-1",
        "state": "running",
        "instance_type": "t3.medium",
        "private_ip": "10.20.1.15",
        "public_ip": "203.0.113.10",
        "public_ip_kind": "elastic",
        "allocation_id": "eipalloc-0webprod",
        "vpc_id": "vpc-0prodTokyo",
        "subnet_id": "subnet-1",
        "security_groups": ["sg-0webprod (web)"],
    }


def test_instance_from_snapshot_missing_raises_value_error():
    try:
        lookup_instance_from_snapshot("i-missing", "prod", "ap-northeast-1", snapshot)
    except ValueError as exc:
        assert str(exc) == "在 profile prod 的区域 ap-northeast-1 里没有找到实例 i-missing"
    else:
        raise AssertionError("missing instance should raise ValueError")


def test_sg_users_from_snapshot_lists_instance_and_load_balancer():
    result = sg_users_from_snapshot("web", "prod", "ap-northeast-1", snapshot)
    assert result["account_id"] == "111122223333"
    assert result["profile"] == "prod"
    assert result["region"] == "ap-northeast-1"
    assert result["group_name"] == "web"
    assert result["groups"][0]["group_id"] == "sg-0webprod"
    assert result["groups"][0]["instances"][0]["instance_id"] == "i-0webprod001"
    assert result["groups"][0]["load_balancers"][0]["name"] == "web-tokyo"


def test_endpoint_from_snapshot_keeps_live_fields():
    result = lookup_endpoint_from_snapshot("mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com", snapshot)
    assert result["input"] == "mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com"
    assert result["host"] == "mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com"
    assert result["matches"][0]["kind"] == "aurora"
    assert result["matches"][0]["name"] == "mydb"
    assert result["matches"][0]["endpoint"] == "mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com"
    assert "issues" in result


def test_cli_instance_inventory_does_not_create_aws_client(monkeypatch, capsys):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    monkeypatch.setattr("aws_ip_lookup.scoped.default_client_factory", boom)
    code = main(
        [
            "instance",
            "i-0webprod001",
            "--profile",
            "prod",
            "--region",
            "ap-northeast-1",
            "--inventory",
            str(FIXTURE),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["subnet_id"] == "subnet-1"
    assert payload["state"] == "running"


def test_cli_sg_users_inventory_does_not_create_aws_client(monkeypatch, capsys):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    monkeypatch.setattr("aws_ip_lookup.scoped.default_client_factory", boom)
    code = main(
        [
            "sg-users",
            "web",
            "--profile",
            "prod",
            "--region",
            "ap-northeast-1",
            "--inventory",
            str(FIXTURE),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["groups"][0]["group_id"] == "sg-0webprod"


def test_cli_endpoint_inventory_does_not_create_aws_client(monkeypatch, capsys):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    monkeypatch.setattr("aws_ip_lookup.endpoint_lookup.default_client_factory", boom)
    code = main(
        [
            "endpoint",
            "mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com",
            "--inventory",
            str(FIXTURE),
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 0
    assert payload["matches"][0]["role"] == "reader"


def test_cli_endpoint_inventory_filters_profile_and_region(monkeypatch, capsys):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    code = main(
        [
            "endpoint",
            "shared-mysql.xxxx.ap-southeast-1.rds.amazonaws.com",
            "--inventory",
            str(FIXTURE),
            "--profile",
            "prod",
            "--region",
            "ap-northeast-1",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert code == 1
    assert payload["matches"] == []


def test_cli_instance_and_sg_users_still_require_profile_and_region():
    for command in (
        ["instance", "i-0webprod001", "--inventory", str(FIXTURE)],
        ["instance", "i-0webprod001", "--profile", "prod", "--inventory", str(FIXTURE)],
        ["sg-users", "web", "--inventory", str(FIXTURE)],
        ["sg-users", "web", "--region", "ap-northeast-1", "--inventory", str(FIXTURE)],
    ):
        try:
            main(command)
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError(f"{command} should require --profile and --region")


def test_cli_offline_instance_sg_users_endpoint_reject_old_snapshot(tmp_path, capsys):
    path = tmp_path / "old.json"
    path.write_text('{"generated_at":"","records":[]}', encoding="utf-8")
    for command in (
        ["instance", "i-0webprod001", "--profile", "prod", "--region", "ap-northeast-1", "--inventory", str(path)],
        ["sg-users", "web", "--profile", "prod", "--region", "ap-northeast-1", "--inventory", str(path)],
        ["endpoint", "mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com", "--inventory", str(path)],
    ):
        code = main(command)
        captured = capsys.readouterr()
        assert code == 2
        assert "请重新执行 aws-radar inventory 生成完整快照" in captured.err


def test_cli_trace_role_name_without_accounts_fails(capsys):
    code = main(
        [
            "trace",
            "https://app.example.com/",
            "--inventory",
            str(FIXTURE),
            "--role-name",
            "OrganizationAccountAccessRole",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "--accounts" in captured.err
