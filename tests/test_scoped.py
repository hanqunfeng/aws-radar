from aws_ip_lookup.scoped import (
    find_security_group_users,
    format_instance,
    format_load_balancer,
    format_security_group_users,
    lookup_instance,
    lookup_load_balancer,
)


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        return self.pages


class FakeEc2:
    def describe_instances(self, InstanceIds=None, Filters=None):
        instance = {
            "InstanceId": "i-0webprod001",
            "InstanceType": "t3.medium",
            "State": {"Name": "running"},
            "PrivateIpAddress": "10.20.1.15",
            "PublicIpAddress": "203.0.113.10",
            "VpcId": "vpc-1",
            "SubnetId": "subnet-1",
            "Tags": [{"Key": "Name", "Value": "web-prod-1"}],
            "SecurityGroups": [{"GroupId": "sg-web", "GroupName": "web"}],
        }
        if InstanceIds and InstanceIds != ["i-0webprod001"]:
            return {"Reservations": []}
        if Filters:
            return {"Reservations": [{"Instances": [instance]}]}
        return {"Reservations": [{"Instances": [instance]}]}

    def describe_addresses(self, PublicIps=None):
        return {"Addresses": [{"PublicIp": "203.0.113.10", "AllocationId": "eipalloc-1"}]}

    def describe_security_groups(self, Filters=None, GroupIds=None):
        groups = [
            {"GroupId": "sg-web", "GroupName": "web", "VpcId": "vpc-1"},
            {"GroupId": "sg-web-b", "GroupName": "web", "VpcId": "vpc-2"},
        ]
        if GroupIds:
            groups = [item for item in groups if item["GroupId"] in GroupIds]
        return {"SecurityGroups": groups}

    def describe_listeners(self, LoadBalancerArn=None):
        return {"Listeners": [{"Protocol": "HTTPS", "Port": 443}]}

    def get_paginator(self, operation):
        if operation == "describe_instances":
            return FakePaginator([self.describe_instances(Filters=[{"Name": "instance.group-id"}])])
        if operation == "describe_load_balancers":
            return FakePaginator(
                [
                    {
                        "LoadBalancers": [
                            {
                                "LoadBalancerName": "web-alb",
                                "LoadBalancerArn": "arn:aws:elasticloadbalancing:alb/web-alb",
                                "Type": "application",
                                "DNSName": "web-alb.elb.ap-northeast-1.amazonaws.com",
                                "Scheme": "internet-facing",
                                "State": {"Code": "active"},
                                "VpcId": "vpc-1",
                                "AvailabilityZones": [{"ZoneName": "ap-northeast-1a"}],
                                "SecurityGroups": ["sg-web"],
                            }
                        ]
                    }
                ]
            )
        raise AssertionError(operation)


class FakeElb:
    def describe_load_balancers(self):
        return {"LoadBalancerDescriptions": []}


class FakeSts:
    def get_caller_identity(self):
        return {"Account": "111122223333"}


def factory(service, region):
    if service == "sts":
        return FakeSts()
    if service == "ec2":
        return FakeEc2()
    if service == "elbv2":
        return FakeEc2()
    if service == "elb":
        return FakeElb()
    raise AssertionError(service)


def builder(_target):
    return factory


def test_lookup_instance_includes_type_and_elastic_ip():
    result = lookup_instance("i-0webprod001", "prod", "ap-northeast-1", client_factory_builder=builder)
    assert result["instance_type"] == "t3.medium"
    assert result["public_ip_kind"] == "elastic"
    assert result["security_groups"] == ["sg-web (web)"]
    text = format_instance(result)
    assert "机型: t3.medium" in text
    assert "弹性 IP" in text


def test_security_group_users_split_duplicate_names():
    result = find_security_group_users("web", "prod", "ap-northeast-1", client_factory_builder=builder)
    assert len(result["groups"]) == 2
    assert result["groups"][0]["instances"][0]["instance_id"] == "i-0webprod001"
    assert result["groups"][0]["load_balancers"][0]["name"] == "web-alb"
    text = format_security_group_users(result)
    assert "同名安全组" in text
    assert "web-alb" in text


def test_lookup_load_balancer_by_profile_region_and_dns():
    result = lookup_load_balancer(
        "web-alb.elb.ap-northeast-1.amazonaws.com",
        "prod",
        "ap-northeast-1",
        client_factory_builder=builder,
    )
    assert result["name"] == "web-alb"
    assert result["security_groups"] == ["sg-web (web)"]
    assert result["listeners"] == ["HTTPS:443"]
    text = format_load_balancer(result)
    assert "internet-facing" in text
    assert "sg-web (web)" in text
