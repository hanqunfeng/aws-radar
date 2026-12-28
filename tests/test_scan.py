from aws_ip_lookup.aws_scan import collect_region_inventory, lookup_region
from aws_ip_lookup.iputil import parse_query


class FakePaginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kwargs):
        filters = kwargs.get("Filters") or []
        if not filters:
            return self.pages
        wanted = {item["Name"]: set(item["Values"]) for item in filters}
        filtered = []
        for page in self.pages:
            key = next(iter(page))
            kept = []
            for item in page[key]:
                if _eni_matches(item, wanted):
                    kept.append(item)
            filtered.append({key: kept})
        return filtered


def _eni_matches(eni, wanted):
    private_ips = {eni.get("PrivateIpAddress")}
    public_ips = set()
    for address in eni.get("PrivateIpAddresses", []):
        private_ips.add(address.get("PrivateIpAddress"))
        public_ip = (address.get("Association") or {}).get("PublicIp")
        if public_ip:
            public_ips.add(public_ip)
    top_public = (eni.get("Association") or {}).get("PublicIp")
    if top_public:
        public_ips.add(top_public)
    checks = {
        "addresses.private-ip-address": private_ips,
        "private-ip-address": private_ips,
        "association.public-ip": public_ips,
        "addresses.association.public-ip": public_ips,
    }
    for name, values in wanted.items():
        if name in checks and checks[name].isdisjoint(values):
            return False
    return True


class FakeEc2:
    def __init__(self):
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

    def can_paginate(self, operation):
        return operation != "describe_addresses"

    def get_paginator(self, operation):
        if operation == "describe_network_interfaces":
            return FakePaginator([{"NetworkInterfaces": self.enis}])
        if operation == "describe_instances":
            return FakePaginator(
                [
                    {
                        "Reservations": [
                            {
                                "Instances": [
                                    {
                                        "InstanceId": "i-1",
                                        "InstanceType": "t3.medium",
                                        "Tags": [{"Key": "Name", "Value": "web-prod-1"}],
                                    }
                                ]
                            }
                        ]
                    }
                ]
            )
        raise AssertionError(operation)

    def describe_addresses(self, PublicIps=None):
        if PublicIps:
            found = [item for item in self.addresses if item["PublicIp"] in PublicIps]
            if not found:
                from botocore.exceptions import ClientError

                raise ClientError(
                    {"Error": {"Code": "InvalidAddress.NotFound", "Message": "not found"}},
                    "DescribeAddresses",
                )
            return {"Addresses": found}
        return {"Addresses": self.addresses}


def factory(service, region):
    assert service == "ec2"
    return FakeEc2()


def test_collect_region_inventory_maps_public_and_private_ips():
    records = collect_region_inventory(
        factory,
        account_id="111122223333",
        account_label="prod",
        profile="prod",
        region="ap-northeast-1",
    )
    by_ip = {item.ip: item for item in records}
    assert by_ip["203.0.113.10"].region == "ap-northeast-1"
    assert by_ip["203.0.113.10"].name == "web-prod-1"
    assert by_ip["10.20.1.15"].scope == "private"
    assert by_ip["203.0.113.10"].security_groups == ("sg-web (web)",)
    assert by_ip["203.0.113.10"].instance_type == "t3.medium"
    assert by_ip["203.0.113.10"].public_ip_kind == "elastic"
    assert by_ip["203.0.113.10"].allocation_id == "eipalloc-1"
    assert by_ip["10.20.1.15"].public_ip == "203.0.113.10"
    assert by_ip["10.20.1.15"].public_ip_kind == "elastic"
    assert by_ip["10.20.1.15"].allocation_id == "eipalloc-1"


def test_lookup_region_finds_public_ip():
    records = lookup_region(
        factory,
        parse_query("203.0.113.10"),
        account_id="111122223333",
        account_label="prod",
        profile="prod",
        region="ap-northeast-1",
    )
    assert len(records) == 1
    assert records[0].account_id == "111122223333"
    assert records[0].resource_id == "eni-1"
    assert records[0].private_ip == "10.20.1.15"
    assert records[0].public_ip == "203.0.113.10"
    assert records[0].public_ip_kind == "elastic"


def test_lookup_region_private_ip_includes_elastic_public_ip():
    records = lookup_region(
        factory,
        parse_query("10.20.1.15"),
        account_id="111122223333",
        account_label="prod",
        profile="prod",
        region="ap-northeast-1",
    )
    assert len(records) == 1
    assert records[0].ip == "10.20.1.15"
    assert records[0].private_ip == "10.20.1.15"
    assert records[0].public_ip == "203.0.113.10"
    assert records[0].public_ip_kind == "elastic"
    assert records[0].allocation_id == "eipalloc-1"
