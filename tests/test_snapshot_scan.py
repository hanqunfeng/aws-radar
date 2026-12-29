import json

from botocore.exceptions import ClientError

from aws_ip_lookup.aws_scan import AccountTarget
from aws_ip_lookup.cli import main
from aws_ip_lookup.snapshot import Snapshot, load_snapshot
from aws_ip_lookup.snapshot_scan import build_snapshot

ACCOUNT_IDS = {
    "prod": "111122223333",
    "staging": "444455556666",
}

ALB_ARN = "arn:aws:elasticloadbalancing:us-west-2:111122223333:loadbalancer/app/web-alb/abc"
LISTENER_ARN = f"{ALB_ARN.replace('loadbalancer', 'listener')}/def"
TARGET_GROUP_ARN = "arn:aws:elasticloadbalancing:us-west-2:111122223333:targetgroup/web/xyz"
RAW_CONDITIONS = [
    {
        "Field": "path-pattern",
        "PathPatternConfig": {"Values": ["/api/*"]},
    }
]
RAW_ACTIONS = [
    {
        "Type": "forward",
        "TargetGroupArn": TARGET_GROUP_ARN,
    }
]


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return self.pages


class CallCounter:
    def __init__(self):
        self.cloudfront = 0
        self.globalaccelerator = 0
        self.cloudfront_regions: list[str | None] = []
        self.ga_regions: list[str | None] = []


class FakeSts:
    def __init__(self, account_id: str):
        self.account_id = account_id

    def get_caller_identity(self):
        return {"Account": self.account_id, "Arn": f"arn:aws:iam::{self.account_id}:root"}


class FakeEc2:
    def __init__(self, region: str):
        self.region = region
        self.instance = {
            "InstanceId": "i-1",
            "InstanceType": "t3.medium",
            "State": {"Name": "running"},
            "PrivateIpAddress": "10.20.1.15",
            "PublicIpAddress": "203.0.113.10",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-1",
            "Tags": [{"Key": "Name", "Value": "web-prod-1"}],
            "SecurityGroups": [{"GroupId": "sg-web", "GroupName": "web"}],
        }
        self.enis = [
            {
                "NetworkInterfaceId": "eni-1",
                "OwnerId": "111122223333",
                "PrivateIpAddress": "10.20.1.15",
                "InterfaceType": "interface",
                "Description": "",
                "VpcId": "vpc-1",
                "Association": {"PublicIp": "203.0.113.10"},
                "Attachment": {"InstanceId": "i-1"},
                "PrivateIpAddresses": [
                    {
                        "PrivateIpAddress": "10.20.1.15",
                        "Association": {"PublicIp": "203.0.113.10"},
                    }
                ],
                "Ipv6Addresses": [],
                "Groups": [{"GroupId": "sg-web", "GroupName": "web"}],
            }
        ]
        self.addresses = [
            {
                "PublicIp": "203.0.113.10",
                "AllocationId": "eipalloc-1",
                "AssociationId": "eipassoc-1",
                "InstanceId": "i-1",
                "PrivateIpAddress": "10.20.1.15",
                "Tags": [{"Key": "Name", "Value": "web-eip"}],
            }
        ]
        self.security_groups = [
            {
                "GroupId": "sg-web",
                "GroupName": "web",
                "VpcId": "vpc-1",
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "10.20.1.0/24"}],
                        "Ipv6Ranges": [],
                        "UserIdGroupPairs": [],
                    }
                ],
                "IpPermissionsEgress": [
                    {
                        "IpProtocol": "-1",
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                        "Ipv6Ranges": [],
                        "UserIdGroupPairs": [],
                    }
                ],
            }
        ]

    def can_paginate(self, operation):
        return operation != "describe_addresses"

    def get_paginator(self, operation):
        if operation == "describe_network_interfaces":
            return FakePaginator([{"NetworkInterfaces": self.enis}])
        if operation == "describe_instances":
            return FakePaginator([{"Reservations": [{"Instances": [self.instance]}]}])
        if operation == "describe_security_groups":
            return FakePaginator([{"SecurityGroups": self.security_groups}])
        raise AssertionError(operation)

    def describe_instances(self, InstanceIds=None, Filters=None):
        if InstanceIds and "i-1" not in InstanceIds:
            return {"Reservations": []}
        return {"Reservations": [{"Instances": [self.instance]}]}

    def describe_addresses(self, PublicIps=None):
        if PublicIps:
            found = [item for item in self.addresses if item["PublicIp"] in PublicIps]
            if not found:
                raise ClientError(
                    {"Error": {"Code": "InvalidAddress.NotFound", "Message": "not found"}},
                    "DescribeAddresses",
                )
            return {"Addresses": found}
        return {"Addresses": self.addresses}

    def describe_security_groups(self, GroupIds=None, Filters=None):
        groups = self.security_groups
        if GroupIds:
            groups = [item for item in groups if item["GroupId"] in GroupIds]
        return {"SecurityGroups": groups}

    def describe_regions(self, AllRegions=False):
        return {"Regions": [{"RegionName": "us-west-2"}]}


class FakeElbv2:
    def get_paginator(self, operation):
        if operation != "describe_load_balancers":
            raise AssertionError(operation)
        return FakePaginator(
            [
                {
                    "LoadBalancers": [
                        {
                            "LoadBalancerName": "web-alb",
                            "LoadBalancerArn": ALB_ARN,
                            "Type": "application",
                            "DNSName": "web-alb-123.elb.us-west-2.amazonaws.com",
                            "Scheme": "internet-facing",
                            "State": {"Code": "active"},
                            "VpcId": "vpc-1",
                            "AvailabilityZones": [{"ZoneName": "us-west-2a"}],
                            "SecurityGroups": ["sg-web"],
                        }
                    ]
                }
            ]
        )

    def describe_listeners(self, LoadBalancerArn=None):
        return {
            "Listeners": [
                {
                    "ListenerArn": LISTENER_ARN,
                    "Protocol": "HTTPS",
                    "Port": 443,
                }
            ]
        }

    def describe_rules(self, ListenerArn=None):
        return {
            "Rules": [
                {
                    "Priority": "10",
                    "IsDefault": False,
                    "Conditions": RAW_CONDITIONS,
                    "Actions": RAW_ACTIONS,
                },
                {
                    "Priority": "default",
                    "IsDefault": True,
                    "Conditions": [],
                    "Actions": RAW_ACTIONS,
                },
            ]
        }

    def describe_target_groups(self, TargetGroupArns=None):
        return {
            "TargetGroups": [
                {
                    "TargetGroupArn": TARGET_GROUP_ARN,
                    "TargetGroupName": "web",
                    "TargetType": "instance",
                }
            ]
        }

    def describe_target_health(self, TargetGroupArn=None):
        return {
            "TargetHealthDescriptions": [
                {
                    "Target": {"Id": "i-1", "Port": 8080},
                    "TargetHealth": {"State": "healthy"},
                }
            ]
        }


class FakeClassicElb:
    def describe_load_balancers(self):
        return {"LoadBalancerDescriptions": []}


class FakeCloudFront:
    def __init__(self, counter: CallCounter, region: str | None):
        counter.cloudfront += 1
        counter.cloudfront_regions.append(region)

    def list_distributions(self, Marker=None):
        return {
            "DistributionList": {
                "Items": [
                    {
                        "Id": "E123",
                        "DomainName": "d123.cloudfront.net",
                        "Aliases": {"Items": ["cdn.example.com"]},
                        "Origins": {"Items": [{"DomainName": "origin.example.com"}]},
                    }
                ],
                "IsTruncated": False,
            }
        }


class FakeGlobalAccelerator:
    def __init__(self, counter: CallCounter, region: str | None):
        counter.globalaccelerator += 1
        counter.ga_regions.append(region)

    def list_accelerators(self):
        return {
            "Accelerators": [
                {
                    "AcceleratorArn": "arn:aws:globalaccelerator::111122223333:accelerator/abc",
                    "Name": "example",
                    "DnsName": "example.awsglobalaccelerator.com",
                    "DualStackDnsName": "dualstack.example.awsglobalaccelerator.com",
                }
            ]
        }

    def list_listeners(self, AcceleratorArn=None):
        return {"Listeners": [{"ListenerArn": "arn:aws:globalaccelerator::111122223333:accelerator/abc/listener/1"}]}

    def list_endpoint_groups(self, ListenerArn=None):
        return {
            "EndpointGroups": [
                {"EndpointDescriptions": [{"EndpointId": "web-alb-123.elb.us-west-2.amazonaws.com"}]}
            ]
        }


class FakeApiGateway:
    def get_domain_names(self):
        return {
            "items": [
                {
                    "domainName": "api.example.com",
                    "regionalDomainName": "d-abc.execute-api.us-west-2.amazonaws.com",
                    "distributionDomainName": "dxyz.cloudfront.net",
                }
            ]
        }


class FakeApiGatewayV2:
    def get_domain_names(self):
        return {"Items": []}


class FakeRds:
    def __init__(self, fail: bool = False):
        self.fail = fail

    def get_paginator(self, operation):
        if self.fail:
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "rds denied"}},
                "DescribeDBInstances",
            )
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
                                    "Address": "app-mysql.xxxx.us-west-2.rds.amazonaws.com",
                                    "Port": 3306,
                                },
                                "DBSubnetGroup": {"VpcId": "vpc-1"},
                                "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-web"}],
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
            return FakePaginator([{"ReplicationGroups": []}])
        if operation == "describe_cache_clusters":
            return FakePaginator([{"CacheClusters": []}])
        raise AssertionError(operation)

    def describe_cache_clusters(self, CacheClusterId=None):
        return {"CacheClusters": []}


def make_fake_factory(
    *,
    fail_rds_for: set[tuple[str, str]] | None = None,
    counter: CallCounter | None = None,
):
    fail_rds_for = fail_rds_for or set()
    counter = counter or CallCounter()

    def builder(target: AccountTarget):
        account_id = target.account_id or ACCOUNT_IDS.get(target.profile or target.label, "111122223333")

        def factory(service, region):
            if service == "sts":
                return FakeSts(account_id)
            if service == "ec2":
                return FakeEc2(region or "us-east-1")
            if service == "elbv2":
                return FakeElbv2()
            if service == "elb":
                return FakeClassicElb()
            if service == "cloudfront":
                return FakeCloudFront(counter, region)
            if service == "globalaccelerator":
                return FakeGlobalAccelerator(counter, region)
            if service == "apigateway":
                return FakeApiGateway()
            if service == "apigatewayv2":
                return FakeApiGatewayV2()
            if service == "rds":
                key = (target.profile or target.label, region or "")
                return FakeRds(fail=key in fail_rds_for)
            if service == "elasticache":
                return FakeCache()
            raise AssertionError(f"unexpected service {service}")

        return factory

    builder.counter = counter
    return builder


def fake_factory(target: AccountTarget):
    return make_fake_factory()(target)


def test_build_snapshot_writes_all_sections():
    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=fake_factory,
    )
    payload = snapshot.to_dict()
    assert "records" not in payload
    assert payload["ips"]
    assert payload["instances"][0]["subnet_id"] == "subnet-1"
    assert payload["load_balancers"][0]["listeners"]
    assert "dualstack.example.awsglobalaccelerator.com" in payload["frontends"][0]["match_names"]
    assert payload["security_groups"]
    assert payload["endpoints"]


def test_region_api_failure_records_issue_and_continues():
    snapshot = build_snapshot(
        [
            AccountTarget(label="prod", profile="prod"),
            AccountTarget(label="staging", profile="staging"),
        ],
        regions=["us-west-2"],
        client_factory_builder=make_fake_factory(fail_rds_for={("staging", "us-west-2")}),
    )
    payload = snapshot.to_dict()
    assert payload["ips"]
    assert any(item["account_id"] == "111122223333" for item in payload["endpoints"])
    assert payload["issues"]
    staging_issues = [item for item in payload["issues"] if item.get("account_id") == "444455556666"]
    assert staging_issues
    assert all(item.get("account_id") for item in payload["issues"])
    staging_endpoints = [item for item in payload["endpoints"] if item["account_id"] == "444455556666"]
    assert staging_endpoints == []
    assert any(item.account_id == "111122223333" for item in snapshot.ips)


def test_load_balancer_keeps_raw_rule_conditions_and_actions():
    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=fake_factory,
    )
    balancer = snapshot.load_balancers[0]
    listener = balancer["listeners"][0]
    assert listener["listener"] == "HTTPS:443"
    assert listener["protocol"] == "HTTPS"
    assert listener["port"] == 443
    custom = next(rule for rule in listener["rules"] if not rule["is_default"])
    assert custom["priority"] == "10"
    assert custom["conditions"] == RAW_CONDITIONS
    assert custom["actions"] == RAW_ACTIONS
    assert custom["targets"]
    assert custom["targets"][0]["id"] == "i-1"
    assert custom["targets"][0]["health"] == "healthy"
    default = next(rule for rule in listener["rules"] if rule["is_default"])
    assert default["priority"] == "default"


def test_frontends_store_match_names_for_offline_lookup():
    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=fake_factory,
    )
    by_kind = {}
    for item in snapshot.frontends:
        by_kind.setdefault(item["kind"], []).append(item)
    cloudfront = by_kind["cloudfront"][0]
    assert "d123.cloudfront.net" in cloudfront["match_names"]
    assert "cdn.example.com" in cloudfront["match_names"]
    accelerator = by_kind["globalaccelerator"][0]
    assert "example.awsglobalaccelerator.com" in accelerator["match_names"]
    assert "dualstack.example.awsglobalaccelerator.com" in accelerator["match_names"]
    api = by_kind["apigateway"][0]
    assert "api.example.com" in api["match_names"]
    assert "d-abc.execute-api.us-west-2.amazonaws.com" in api["match_names"]
    assert "dxyz.cloudfront.net" in api["match_names"]


def test_cloudfront_and_global_accelerator_collected_once_per_account():
    counter = CallCounter()
    build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2", "us-east-1"],
        client_factory_builder=make_fake_factory(counter=counter),
    )
    assert counter.cloudfront == 1
    assert counter.globalaccelerator == 1


def test_format_snapshot_summary_lists_section_counts():
    from aws_ip_lookup.report import format_snapshot_summary

    snapshot = Snapshot(
        generated_at="2026-12-28T06:40:00+00:00",
        scanned=[{"account_label": "prod", "account_id": "111122223333", "region": "us-west-2", "profile": "prod"}],
        ips=[],
        instances=[{"instance_id": "i-1"}],
        load_balancers=[{"id": "alb"}],
        frontends=[{"id": "E123"}, {"id": "ga"}],
        security_groups=[{"group_id": "sg-web"}],
        endpoints=[{"name": "app-mysql"}],
    )
    text = format_snapshot_summary(snapshot)
    assert "IP: 0" in text
    assert "实例: 1" in text
    assert "负载均衡: 1" in text
    assert "入口: 2" in text
    assert "安全组: 1" in text
    assert "终端节点: 1" in text


def test_classic_elb_failure_keeps_application_load_balancers():
    builder = make_fake_factory()

    def failing_builder(target: AccountTarget):
        factory = builder(target)

        def wrapped(service, region):
            client = factory(service, region)
            if service == "elb":
                class Boom:
                    def describe_load_balancers(self):
                        raise ClientError(
                            {"Error": {"Code": "AccessDenied", "Message": "classic denied"}},
                            "DescribeLoadBalancers",
                        )

                return Boom()
            return client

        return wrapped

    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=failing_builder,
    )
    assert snapshot.load_balancers
    assert snapshot.load_balancers[0]["kind"] == "application"
    assert snapshot.issues
    assert all(issue.account_id == "111122223333" for issue in snapshot.issues)


def test_cli_inventory_writes_complete_snapshot(tmp_path, monkeypatch, capsys):
    output = tmp_path / "inventory.json"
    monkeypatch.setattr(
        "aws_ip_lookup.cli._targets_from_args",
        lambda args: [AccountTarget(label="prod", profile="prod")],
    )
    monkeypatch.setattr(
        "aws_ip_lookup.snapshot_scan.default_client_factory",
        make_fake_factory(),
        raising=False,
    )
    monkeypatch.setattr(
        "aws_ip_lookup.aws_scan.default_client_factory",
        make_fake_factory(),
    )
    code = main(["inventory", "--profiles", "prod", "--regions", "us-west-2", "-o", str(output)])
    captured = capsys.readouterr()
    assert code == 0
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert "records" not in payload
    assert payload["ips"]
    assert payload["instances"]
    assert payload["load_balancers"]
    assert payload["frontends"]
    assert payload["security_groups"]
    assert payload["endpoints"]
    loaded = load_snapshot(str(output))
    assert loaded.instances[0]["subnet_id"] == "subnet-1"
    assert "实例" in captured.out
    assert "负载均衡" in captured.out


def _replace_service(service_name: str, client):
    base = make_fake_factory()

    def builder(target: AccountTarget):
        factory = base(target)

        def wrapped(service, region):
            if service == service_name:
                return client
            return factory(service, region)

        return wrapped

    return builder


def test_snapshot_paginates_global_accelerators():
    class PagedGA:
        def list_accelerators(self, NextToken=None, MaxResults=None):
            if not NextToken:
                return {
                    "Accelerators": [
                        {
                            "AcceleratorArn": "arn:aws:globalaccelerator::111122223333:accelerator/page1",
                            "Name": "page1",
                            "DnsName": "page1.awsglobalaccelerator.com",
                            "DualStackDnsName": "dualstack.page1.awsglobalaccelerator.com",
                        }
                    ],
                    "NextToken": "ga-page-2",
                }
            assert NextToken == "ga-page-2"
            return {
                "Accelerators": [
                    {
                        "AcceleratorArn": "arn:aws:globalaccelerator::111122223333:accelerator/page2",
                        "Name": "page2",
                        "DnsName": "page2.awsglobalaccelerator.com",
                        "DualStackDnsName": "dualstack.page2.awsglobalaccelerator.com",
                    }
                ]
            }

        def list_listeners(self, AcceleratorArn=None, NextToken=None, MaxResults=None):
            return {"Listeners": []}

        def list_endpoint_groups(self, ListenerArn=None, NextToken=None, MaxResults=None):
            return {"EndpointGroups": []}

    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=_replace_service("globalaccelerator", PagedGA()),
    )
    names = [item["dns_name"] for item in snapshot.frontends if item["kind"] == "globalaccelerator"]
    match_names = [name for item in snapshot.frontends if item["kind"] == "globalaccelerator" for name in item["match_names"]]
    assert names == ["page1.awsglobalaccelerator.com", "page2.awsglobalaccelerator.com"]
    assert "dualstack.page2.awsglobalaccelerator.com" in match_names


def test_snapshot_paginates_api_gateway_custom_domains():
    class PagedRest:
        def get_domain_names(self, position=None, limit=None):
            if not position:
                return {
                    "items": [
                        {
                            "domainName": "api-page1.example.com",
                            "regionalDomainName": "d-page1.execute-api.us-west-2.amazonaws.com",
                            "distributionDomainName": "dpage1.cloudfront.net",
                        }
                    ],
                    "position": "rest-page-2",
                }
            assert position == "rest-page-2"
            return {
                "items": [
                    {
                        "domainName": "api-page2.example.com",
                        "regionalDomainName": "d-page2.execute-api.us-west-2.amazonaws.com",
                        "distributionDomainName": "dpage2.cloudfront.net",
                    }
                ]
            }

    class PagedHttp:
        def get_domain_names(self, NextToken=None, MaxResults=None):
            if not NextToken:
                return {
                    "Items": [
                        {
                            "DomainName": "http-page1.example.com",
                            "DomainNameConfigurations": [
                                {"ApiGatewayDomainName": "d-http1.execute-api.us-west-2.amazonaws.com"}
                            ],
                        }
                    ],
                    "NextToken": "http-page-2",
                }
            assert NextToken == "http-page-2"
            return {
                "Items": [
                    {
                        "DomainName": "http-page2.example.com",
                        "DomainNameConfigurations": [
                            {"ApiGatewayDomainName": "d-http2.execute-api.us-west-2.amazonaws.com"}
                        ],
                    }
                ]
            }

    base = make_fake_factory()

    def builder(target: AccountTarget):
        factory = base(target)

        def wrapped(service, region):
            if service == "apigateway":
                return PagedRest()
            if service == "apigatewayv2":
                return PagedHttp()
            return factory(service, region)

        return wrapped

    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=builder,
    )
    rest_names = [name for item in snapshot.frontends if item["kind"] == "apigateway" for name in item["match_names"]]
    http_names = [name for item in snapshot.frontends if item["kind"] == "apigatewayv2" for name in item["match_names"]]
    assert "api-page1.example.com" in rest_names
    assert "api-page2.example.com" in rest_names
    assert "d-page2.execute-api.us-west-2.amazonaws.com" in rest_names
    assert "dpage2.cloudfront.net" in rest_names
    assert "http-page1.example.com" in http_names
    assert "http-page2.example.com" in http_names
    assert "d-http2.execute-api.us-west-2.amazonaws.com" in http_names


def test_snapshot_paginates_classic_load_balancers():
    class PagedClassic:
        def describe_load_balancers(self, Marker=None, PageSize=None):
            if not Marker:
                return {
                    "LoadBalancerDescriptions": [
                        {
                            "LoadBalancerName": "classic-page1",
                            "DNSName": "classic-page1-123.us-west-2.elb.amazonaws.com",
                            "Scheme": "internet-facing",
                            "VPCId": "vpc-1",
                            "AvailabilityZones": ["us-west-2a"],
                            "Instances": [],
                            "SecurityGroups": [],
                        }
                    ],
                    "NextMarker": "classic-page-2",
                }
            assert Marker == "classic-page-2"
            return {
                "LoadBalancerDescriptions": [
                    {
                        "LoadBalancerName": "classic-page2",
                        "DNSName": "classic-page2-123.us-west-2.elb.amazonaws.com",
                        "Scheme": "internet-facing",
                        "VPCId": "vpc-1",
                        "AvailabilityZones": ["us-west-2b"],
                        "Instances": [],
                        "SecurityGroups": [],
                    }
                ]
            }

    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=_replace_service("elb", PagedClassic()),
    )
    classic_names = [item["name"] for item in snapshot.load_balancers if item["kind"] == "classic"]
    assert classic_names == ["classic-page1", "classic-page2"]
    assert any(item["kind"] == "application" for item in snapshot.load_balancers)


def test_snapshot_paginates_accelerator_listeners_and_endpoint_groups():
    class PagedGA:
        def list_accelerators(self, NextToken=None, MaxResults=None):
            return {
                "Accelerators": [
                    {
                        "AcceleratorArn": "arn:aws:globalaccelerator::111122223333:accelerator/abc",
                        "Name": "example",
                        "DnsName": "example.awsglobalaccelerator.com",
                        "DualStackDnsName": "dualstack.example.awsglobalaccelerator.com",
                    }
                ]
            }

        def list_listeners(self, AcceleratorArn=None, NextToken=None, MaxResults=None):
            if not NextToken:
                return {
                    "Listeners": [{"ListenerArn": "arn:listener/page1"}],
                    "NextToken": "listener-page-2",
                }
            assert NextToken == "listener-page-2"
            return {"Listeners": [{"ListenerArn": "arn:listener/page2"}]}

        def list_endpoint_groups(self, ListenerArn=None, NextToken=None, MaxResults=None):
            if ListenerArn == "arn:listener/page1" and not NextToken:
                return {
                    "EndpointGroups": [
                        {"EndpointDescriptions": [{"EndpointId": "page1-a.elb.us-west-2.amazonaws.com"}]}
                    ],
                    "NextToken": "group-page-2",
                }
            if ListenerArn == "arn:listener/page1":
                assert NextToken == "group-page-2"
                return {
                    "EndpointGroups": [
                        {"EndpointDescriptions": [{"EndpointId": "page1-b.elb.us-west-2.amazonaws.com"}]}
                    ]
                }
            return {
                "EndpointGroups": [
                    {"EndpointDescriptions": [{"EndpointId": "page2.elb.us-west-2.amazonaws.com"}]}
                ]
            }

    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=_replace_service("globalaccelerator", PagedGA()),
    )
    accelerator = next(item for item in snapshot.frontends if item["kind"] == "globalaccelerator")
    assert accelerator["endpoints"] == [
        "page1-a.elb.us-west-2.amazonaws.com",
        "page1-b.elb.us-west-2.amazonaws.com",
        "page2.elb.us-west-2.amazonaws.com",
    ]


def test_snapshot_paginates_load_balancer_listeners_and_rules():
    second_listener_arn = f"{LISTENER_ARN}-http"
    second_rule_actions = [{"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "404"}}]

    class PagedElbv2(FakeElbv2):
        def describe_listeners(self, LoadBalancerArn=None, Marker=None, PageSize=None):
            if not Marker:
                return {
                    "Listeners": [
                        {
                            "ListenerArn": LISTENER_ARN,
                            "Protocol": "HTTPS",
                            "Port": 443,
                        }
                    ],
                    "NextMarker": "listener-page-2",
                }
            assert Marker == "listener-page-2"
            return {
                "Listeners": [
                    {
                        "ListenerArn": second_listener_arn,
                        "Protocol": "HTTP",
                        "Port": 80,
                    }
                ]
            }

        def describe_rules(self, ListenerArn=None, Marker=None, PageSize=None):
            if ListenerArn == second_listener_arn:
                return {
                    "Rules": [
                        {
                            "Priority": "default",
                            "IsDefault": True,
                            "Conditions": [],
                            "Actions": second_rule_actions,
                        }
                    ]
                }
            if not Marker:
                return {
                    "Rules": [
                        {
                            "Priority": "10",
                            "IsDefault": False,
                            "Conditions": RAW_CONDITIONS,
                            "Actions": RAW_ACTIONS,
                        }
                    ],
                    "NextMarker": "rule-page-2",
                }
            assert Marker == "rule-page-2"
            return {
                "Rules": [
                    {
                        "Priority": "default",
                        "IsDefault": True,
                        "Conditions": [],
                        "Actions": RAW_ACTIONS,
                    }
                ]
            }

    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=["us-west-2"],
        client_factory_builder=_replace_service("elbv2", PagedElbv2()),
    )
    listeners = snapshot.load_balancers[0]["listeners"]
    assert [item["listener"] for item in listeners] == ["HTTPS:443", "HTTP:80"]
    https_rules = listeners[0]["rules"]
    assert [rule["priority"] for rule in https_rules] == ["10", "default"]
    assert https_rules[0]["conditions"] == RAW_CONDITIONS
    assert listeners[1]["rules"][0]["actions"] == second_rule_actions


def test_region_list_failure_still_writes_account_when_id_known():
    base = make_fake_factory()

    def builder(target: AccountTarget):
        factory = base(target)

        def wrapped(service, region):
            if service == "ec2" and region == "us-east-1":

                class Boom:
                    def describe_regions(self, AllRegions=False):
                        raise ClientError(
                            {"Error": {"Code": "AccessDenied", "Message": "regions denied"}},
                            "DescribeRegions",
                        )

                return Boom()
            return factory(service, region)

        return wrapped

    snapshot = build_snapshot(
        [AccountTarget(label="prod", profile="prod")],
        regions=None,
        client_factory_builder=builder,
    )
    assert [item["account_id"] for item in snapshot.accounts] == ["111122223333"]
    assert snapshot.accounts[0]["account_label"] == "prod"
    assert snapshot.issues
    assert snapshot.issues[0].account_id == "111122223333"
    assert snapshot.ips == []
