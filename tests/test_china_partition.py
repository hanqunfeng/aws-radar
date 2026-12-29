from aws_ip_lookup.aws_scan import AccountTarget, caller_partition, list_enabled_regions
from aws_ip_lookup.frontends import find_frontends
from aws_ip_lookup.ip_lookup import lookup_ip
from aws_ip_lookup.models import Inventory
from aws_ip_lookup.snapshot_scan import build_snapshot
from test_snapshot_scan import CallCounter, make_fake_factory


class ChinaSts:
    def get_caller_identity(self):
        return {
            "Account": "000011112222",
            "Arn": "arn:aws-cn:iam::000011112222:root",
        }


def china_factory(counter: CallCounter | None = None):
    base = make_fake_factory(counter=counter)

    def builder(target: AccountTarget):
        factory = base(target)

        def wrapped(service, region):
            if service == "sts":
                return ChinaSts()
            if service == "ec2" and region == "cn-north-1":
                client = factory("ec2", region)

                def describe_regions(AllRegions=False):
                    return {"Regions": [{"RegionName": "cn-north-1"}, {"RegionName": "cn-northwest-1"}]}

                client.describe_regions = describe_regions
                return client
            return factory(service, region)

        return wrapped

    builder.counter = counter or base.counter
    return builder


def test_caller_partition_detects_china_arn():
    factory = china_factory()(AccountTarget(label="china", profile="china"))
    assert caller_partition(factory) == "aws-cn"


def test_list_enabled_regions_uses_cn_north_1_for_china_account():
    seen: list[str | None] = []
    inner = china_factory()(AccountTarget(label="china", profile="china"))

    def factory(service, region):
        if service == "ec2":
            seen.append(region)
        return inner(service, region)

    regions = list_enabled_regions(factory)
    assert seen == ["cn-north-1"]
    assert regions == ["cn-north-1", "cn-northwest-1"]


def test_china_inventory_skips_global_accelerator_and_uses_china_cloudfront():
    counter = CallCounter()
    snapshot = build_snapshot(
        [AccountTarget(label="china", profile="china", account_id="000011112222")],
        regions=["cn-north-1"],
        client_factory_builder=china_factory(counter),
    )
    assert counter.globalaccelerator == 0
    assert counter.cloudfront_regions == ["cn-northwest-1"]
    assert all("ListAccelerators" not in issue.message for issue in snapshot.issues)
    assert all(item["kind"] != "globalaccelerator" for item in snapshot.frontends)


def test_overseas_inventory_still_uses_global_control_planes():
    counter = CallCounter()
    build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=make_fake_factory(counter=counter),
    )
    assert counter.globalaccelerator == 1
    assert counter.cloudfront_regions == ["us-east-1"]


def test_mixed_profiles_only_overseas_account_calls_global_accelerator():
    counters = {
        "china": CallCounter(),
        "prod": CallCounter(),
    }
    overseas = make_fake_factory(counter=counters["prod"])
    china = china_factory(counters["china"])

    def builder(target: AccountTarget):
        if target.profile == "china":
            return china(target)
        return overseas(target)

    build_snapshot(
        [
            AccountTarget(label="china", profile="china", account_id="000011112222"),
            AccountTarget(label="prod", profile="prod"),
        ],
        regions=None,
        client_factory_builder=builder,
    )
    assert counters["china"].globalaccelerator == 0
    assert counters["prod"].globalaccelerator == 1


def test_overseas_account_keeps_global_endpoints_even_if_regions_are_china():
    counter = CallCounter()
    build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["cn-north-1"],
        client_factory_builder=make_fake_factory(counter=counter),
    )
    assert counter.globalaccelerator == 1
    assert counter.cloudfront_regions == ["us-east-1"]


def test_mixed_lookup_remaining_regions_stay_within_each_account(monkeypatch):
    calls: list[tuple[list[str], list[str] | None]] = []

    def fake_live_lookup(query, targets, regions=None, workers=12, client_factory_builder=None):
        calls.append(([target.label for target in targets], regions))
        return Inventory(generated_at="", records=[])

    monkeypatch.setattr("aws_ip_lookup.ip_lookup.live_lookup", fake_live_lookup)
    monkeypatch.setattr("aws_ip_lookup.ip_lookup.hinted_regions_for_ip", lambda ip: ["us-west-2"])

    overseas = make_fake_factory()
    china = china_factory()

    def builder(target: AccountTarget):
        if target.profile == "china":
            return china(target)
        return overseas(target)

    lookup_ip(
        "203.0.113.10",
        [
            AccountTarget(label="china", profile="china", account_id="000011112222"),
            AccountTarget(label="prod", profile="prod"),
        ],
        regions=None,
        workers=1,
        client_factory_builder=builder,
    )

    remaining_calls = [item for item in calls if item[1] != ["us-west-2"]]
    assert remaining_calls
    for labels, regions in remaining_calls:
        assert len(labels) == 1
        if labels == ["china"]:
            assert regions == ["cn-north-1", "cn-northwest-1"]
        if labels == ["prod"]:
            assert regions is None or all(not region.startswith("cn-") for region in regions)


def test_china_find_frontends_skips_global_accelerator():
    counter = CallCounter()
    find_frontends(
        [AccountTarget(label="china", profile="china", account_id="000011112222")],
        ["cdn.example.com"],
        regions=["cn-north-1"],
        workers=1,
        client_factory_builder=china_factory(counter),
    )
    assert counter.globalaccelerator == 0
    assert counter.cloudfront_regions == ["cn-northwest-1"]
