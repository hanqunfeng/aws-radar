from pathlib import Path

from aws_ip_lookup.cli import main
from aws_ip_lookup.endpoint_input import parse_endpoint
from aws_ip_lookup.endpoint_lookup import format_endpoint, lookup_endpoint
from aws_ip_lookup.aws_scan import AccountTarget
from aws_ip_lookup.snapshot import load_snapshot
from aws_ip_lookup.snapshot_query import lookup_endpoint_from_snapshot

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "complete-snapshot.json"


def boom(*_args, **_kwargs):
    raise AssertionError("offline query should not create AWS clients")


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return self.pages


class FakeRds:
    def get_paginator(self, operation):
        if operation == "describe_db_instances":
            return FakePaginator(
                [
                    {
                        "DBInstances": [
                            {
                                "DBInstanceIdentifier": "app-mysql",
                                "Engine": "mysql",
                                "EngineVersion": "8.0.35",
                                "DBInstanceStatus": "available",
                                "Endpoint": {
                                    "Address": "app-mysql.xxxx.ap-northeast-1.rds.amazonaws.com",
                                    "Port": 3306,
                                },
                                "DBSubnetGroup": {"VpcId": "vpc-1"},
                                "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-db"}],
                            }
                        ]
                    }
                ]
            )
        if operation == "describe_db_clusters":
            return FakePaginator([{"DBClusters": []}])
        raise AssertionError(operation)


class FakeCache:
    def get_paginator(self, operation):
        if operation == "describe_replication_groups":
            return FakePaginator(
                [
                    {
                        "ReplicationGroups": [
                            {
                                "ReplicationGroupId": "app-redis",
                                "Status": "available",
                                "MemberClusters": ["app-redis-001"],
                                "NodeGroups": [
                                    {
                                        "PrimaryEndpoint": {
                                            "Address": "app-redis.xxxxxx.ng.0001.apne1.cache.amazonaws.com",
                                            "Port": 6379,
                                        }
                                    }
                                ],
                            }
                        ]
                    }
                ]
            )
        if operation == "describe_cache_clusters":
            return FakePaginator([{"CacheClusters": []}])
        raise AssertionError(operation)

    def describe_cache_clusters(self, CacheClusterId=None):
        return {
            "CacheClusters": [
                {
                    "CacheClusterId": CacheClusterId,
                    "Engine": "redis",
                    "EngineVersion": "7.1.0",
                    "SecurityGroups": [{"SecurityGroupId": "sg-redis"}],
                }
            ]
        }


class FakeEc2:
    def describe_security_groups(self, GroupIds=None):
        names = {"sg-db": "db", "sg-redis": "redis"}
        return {
            "SecurityGroups": [
                {"GroupId": group_id, "GroupName": names.get(group_id, "")} for group_id in GroupIds or []
            ]
        }


class FakeSts:
    def get_caller_identity(self):
        return {"Account": "111122223333"}


def factory(service, region):
    return {
        "sts": FakeSts(),
        "rds": FakeRds(),
        "elasticache": FakeCache(),
        "ec2": FakeEc2(),
    }[service]


def builder(_target):
    return factory


def test_parse_endpoint_variants():
    assert parse_endpoint("app-mysql.xxxx.ap-northeast-1.rds.amazonaws.com:3306").port == 3306
    redis = parse_endpoint("redis://app-redis.xxxxxx.ng.0001.apne1.cache.amazonaws.com:6379")
    assert redis.host == "app-redis.xxxxxx.ng.0001.apne1.cache.amazonaws.com"
    jdbc = parse_endpoint("jdbc:mysql://app-mysql.xxxx.ap-northeast-1.rds.amazonaws.com:3306/app")
    assert jdbc.host.endswith(".rds.amazonaws.com")
    assert jdbc.region_hint == "ap-northeast-1"


def test_lookup_rds_and_redis_endpoints():
    targets = [AccountTarget(label="prod", profile="prod")]
    rds = lookup_endpoint(
        "jdbc:mysql://app-mysql.xxxx.ap-northeast-1.rds.amazonaws.com:3306/app",
        targets,
        regions=["ap-northeast-1"],
        client_factory_builder=builder,
    )
    assert rds["matches"][0]["name"] == "app-mysql"
    assert rds["matches"][0]["security_groups"] == ["sg-db (db)"]
    assert rds["matches"][0]["engine_version"] == "8.0.35"

    redis = lookup_endpoint(
        "app-redis.xxxxxx.ng.0001.apne1.cache.amazonaws.com:6379",
        targets,
        regions=["ap-northeast-1"],
        client_factory_builder=builder,
    )
    assert redis["matches"][0]["name"] == "app-redis"
    assert redis["matches"][0]["role"] == "primary"
    text = format_endpoint(redis)
    assert "elasticache" in text
    assert "sg-redis (redis)" in text
    assert "版本: 7.1.0" in text


def test_endpoint_from_snapshot_matches_reader_endpoint():
    result = lookup_endpoint_from_snapshot(
        "mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com",
        load_snapshot(str(FIXTURE)),
    )
    assert result["matches"][0]["role"] == "reader"
    assert result["matches"][0]["name"] == "mydb"
    text = format_endpoint(result)
    assert "aurora / reader" in text


def test_cli_endpoint_inventory_does_not_create_aws_client(monkeypatch):
    monkeypatch.setattr("aws_ip_lookup.cli.build_targets", boom)
    monkeypatch.setattr("aws_ip_lookup.endpoint_lookup.default_client_factory", boom)
    code = main(
        ["endpoint", "mydb.cluster-ro-xxxx.ap-northeast-1.rds.amazonaws.com", "--inventory", str(FIXTURE)]
    )
    assert code == 0
