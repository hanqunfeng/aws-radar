from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from aws_ip_lookup.iputil import Query, ip_in_query, is_internal_ip
from aws_ip_lookup.models import Inventory, IpRecord, ScanIssue

ClientFactory = Callable[[str, str | None], Any]


@dataclass(frozen=True)
class AccountTarget:
    label: str
    profile: str = ""
    account_id: str = ""
    role_arn: str = ""
    source_profile: str = ""


def list_local_profiles() -> list[str]:
    return list(boto3.Session().available_profiles)


def _session_for(target: AccountTarget) -> boto3.Session:
    if target.role_arn:
        base = boto3.Session(profile_name=target.source_profile or None)
        sts = base.client("sts")
        assumed = sts.assume_role(
            RoleArn=target.role_arn,
            RoleSessionName="aws-ip-lookup",
        )
        creds = assumed["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
        )
    if target.profile:
        return boto3.Session(profile_name=target.profile)
    return boto3.Session()


def default_client_factory(target: AccountTarget) -> ClientFactory:
    session = _session_for(target)

    def factory(service: str, region: str | None) -> Any:
        return session.client(service, region_name=region)

    return factory


def resolve_caller_identity(factory: ClientFactory) -> dict[str, str]:
    identity = factory("sts", None).get_caller_identity()
    return {
        "Account": str(identity.get("Account", "")),
        "Arn": str(identity.get("Arn", "")),
    }


def resolve_account_id(factory: ClientFactory) -> str:
    return resolve_caller_identity(factory)["Account"]


def caller_partition(factory: ClientFactory) -> str:
    arn = resolve_caller_identity(factory)["Arn"]
    if arn.startswith("arn:aws-cn:"):
        return "aws-cn"
    return "aws"


def cloudfront_region(partition: str) -> str:
    if partition == "aws-cn":
        return "cn-northwest-1"
    return "us-east-1"


def skip_global_accelerator(partition: str) -> bool:
    return partition == "aws-cn"


def list_enabled_regions(factory: ClientFactory) -> list[str]:
    region = "cn-north-1" if caller_partition(factory) == "aws-cn" else "us-east-1"
    ec2 = factory("ec2", region)
    response = ec2.describe_regions(AllRegions=False)
    return sorted(region["RegionName"] for region in response.get("Regions", []))


def build_targets(
    profiles: list[str] | None,
    role_name: str | None,
    account_ids: list[str] | None,
    source_profile: str | None,
) -> list[AccountTarget]:
    if role_name:
        ids = account_ids or _list_org_accounts(source_profile)
        if not ids:
            raise RuntimeError("使用 --role-name 时需要 --accounts，或当前身份能调用 organizations:ListAccounts")
        targets = []
        for account_id in ids:
            targets.append(
                AccountTarget(
                    label=account_id,
                    account_id=account_id,
                    role_arn=f"arn:aws:iam::{account_id}:role/{role_name}",
                    source_profile=source_profile or "",
                )
            )
        return targets

    chosen = profiles if profiles else list_local_profiles()
    if not chosen:
        return [AccountTarget(label="default")]
    return [AccountTarget(label=profile, profile=profile) for profile in chosen]


def _list_org_accounts(source_profile: str | None) -> list[str]:
    session = boto3.Session(profile_name=source_profile or None)
    org = session.client("organizations")
    account_ids: list[str] = []
    paginator = org.get_paginator("list_accounts")
    for page in paginator.paginate():
        for account in page.get("Accounts", []):
            if account.get("Status") == "ACTIVE":
                account_ids.append(account["Id"])
    return account_ids


def _paginate(client: Any, operation: str, result_key: str, **kwargs: Any) -> Iterable[dict[str, Any]]:
    if client.can_paginate(operation):
        paginator = client.get_paginator(operation)
        for page in paginator.paginate(**kwargs):
            yield from page.get(result_key, [])
        return
    response = getattr(client, operation)(**kwargs)
    yield from response.get(result_key, [])


def _name_from_tags(tags: list[dict[str, str]] | None) -> str:
    for tag in tags or []:
        if tag.get("Key") == "Name":
            return tag.get("Value", "")
    return ""


def _instance_details(ec2: Any, instance_ids: set[str]) -> tuple[dict[str, str], dict[str, str]]:
    names: dict[str, str] = {}
    types: dict[str, str] = {}
    ids = [item for item in instance_ids if item]
    for index in range(0, len(ids), 100):
        chunk = ids[index : index + 100]
        try:
            reservations = _paginate(
                ec2,
                "describe_instances",
                "Reservations",
                InstanceIds=chunk,
            )
        except ClientError:
            return names, types
        for reservation in reservations:
            for instance in reservation.get("Instances", []):
                instance_id = instance["InstanceId"]
                names[instance_id] = _name_from_tags(instance.get("Tags"))
                types[instance_id] = instance.get("InstanceType", "")
    return names, types


def _describe_enis(ec2: Any, filters: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    kwargs: dict[str, Any] = {"IncludeManagedResources": True}
    if filters:
        kwargs["Filters"] = filters
    try:
        return list(_paginate(ec2, "describe_network_interfaces", "NetworkInterfaces", **kwargs))
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in {"InvalidParameter", "UnknownParameter", "InvalidParameterValue"}:
            kwargs.pop("IncludeManagedResources", None)
            return list(_paginate(ec2, "describe_network_interfaces", "NetworkInterfaces", **kwargs))
        raise


def _records_from_eni(
    eni: dict[str, Any],
    *,
    account_id: str,
    account_label: str,
    profile: str,
    region: str,
    instance_names: dict[str, str],
    instance_types: dict[str, str] | None = None,
    elastic_ips: dict[str, str] | None = None,
) -> list[IpRecord]:
    records: list[IpRecord] = []
    attachment = eni.get("Attachment") or {}
    instance_id = attachment.get("InstanceId", "")
    name = instance_names.get(instance_id, "")
    instance_type = (instance_types or {}).get(instance_id, "")
    elastic = elastic_ips or {}
    interface_type = eni.get("InterfaceType", "")
    description = eni.get("Description", "")
    vpc_id = eni.get("VpcId", "")
    resource_id = eni.get("NetworkInterfaceId", "")
    primary_private = eni.get("PrivateIpAddress", "")
    security_groups = tuple(
        f"{group.get('GroupId', '')} ({group.get('GroupName', '')})".strip()
        for group in eni.get("Groups") or []
        if group.get("GroupId")
    )

    def add(ip: str, scope: str, private_ip: str = "", public_ip: str = "") -> None:
        if not ip:
            return
        associated_public = public_ip or (ip if scope == "public" else "")
        records.append(
            IpRecord(
                ip=ip,
                scope=scope,
                account_id=account_id or eni.get("OwnerId", ""),
                account_label=account_label,
                region=region,
                resource_type="eni",
                resource_id=resource_id,
                profile=profile,
                instance_id=instance_id,
                name=name,
                private_ip=private_ip or primary_private,
                interface_type=interface_type,
                description=description,
                vpc_id=vpc_id,
                security_groups=security_groups,
                instance_type=instance_type,
                public_ip=associated_public,
                public_ip_kind=_public_ip_kind(associated_public, elastic),
                allocation_id=elastic.get(associated_public, "") if associated_public else "",
            )
        )

    seen_private: set[str] = set()
    seen_public: set[str] = set()
    primary_public = (eni.get("Association") or {}).get("PublicIp", "")
    for address in eni.get("PrivateIpAddresses", []) or []:
        private_ip = address.get("PrivateIpAddress", "")
        public_ip = (address.get("Association") or {}).get("PublicIp", "")
        if public_ip:
            primary_public = primary_public or public_ip
        if private_ip and private_ip not in seen_private:
            add(private_ip, "private", private_ip, public_ip)
            seen_private.add(private_ip)
        if public_ip and public_ip not in seen_public:
            add(public_ip, "public", private_ip, public_ip)
            seen_public.add(public_ip)

    top_public = (eni.get("Association") or {}).get("PublicIp", "")
    if top_public and top_public not in seen_public:
        add(top_public, "public", primary_private, top_public)
        primary_public = primary_public or top_public

    if primary_private and primary_private not in seen_private:
        add(primary_private, "private", primary_private, primary_public)

    for ipv6 in eni.get("Ipv6Addresses", []) or []:
        add(ipv6.get("Ipv6Address", ""), "ipv6", primary_private, primary_public)

    return records


def _records_from_eip(
    address: dict[str, Any],
    *,
    account_id: str,
    account_label: str,
    profile: str,
    region: str,
) -> list[IpRecord]:
    public_ip = address.get("PublicIp", "")
    if not public_ip:
        return []
    associated = bool(address.get("AssociationId") or address.get("NetworkInterfaceId") or address.get("InstanceId"))
    return [
        IpRecord(
            ip=public_ip,
            scope="public",
            account_id=account_id,
            account_label=account_label,
            region=region,
            resource_type="eip",
            resource_id=address.get("AllocationId", public_ip),
            profile=profile,
            instance_id=address.get("InstanceId", ""),
            name=_name_from_tags(address.get("Tags")),
            private_ip=address.get("PrivateIpAddress", ""),
            description="Elastic IP",
            associated=associated,
            public_ip=public_ip,
            public_ip_kind="elastic",
            allocation_id=address.get("AllocationId", ""),
        )
    ]


def _dedupe(records: list[IpRecord]) -> list[IpRecord]:
    chosen: dict[tuple[str, str, str, str], IpRecord] = {}
    for record in records:
        key = (record.ip, record.account_id or record.account_label, record.region, record.scope)
        existing = chosen.get(key)
        if existing is None:
            chosen[key] = record
            continue
        if existing.resource_type == "eip" and record.resource_type == "eni":
            chosen[key] = _merge_public_ip(record, existing)
        elif record.resource_type == "eip" and existing.resource_type == "eni":
            chosen[key] = _merge_public_ip(existing, record)
        elif not existing.name and record.name:
            chosen[key] = record
    return sorted(
        chosen.values(),
        key=lambda item: (item.ip, item.account_id, item.region, item.resource_id),
    )


def _public_ip_kind(public_ip: str, elastic_ips: dict[str, str]) -> str:
    if not public_ip:
        return ""
    if public_ip in elastic_ips:
        return "elastic"
    return "auto"


def _merge_public_ip(eni_record: IpRecord, eip_record: IpRecord) -> IpRecord:
    data = eni_record.to_dict()
    data["security_groups"] = tuple(data.get("security_groups") or ())
    data["public_ip_kind"] = "elastic"
    data["allocation_id"] = eip_record.allocation_id or eni_record.allocation_id
    if not data.get("name") and eip_record.name:
        data["name"] = eip_record.name
    return IpRecord.from_dict(data)


def _elastic_ip_map(addresses: list[dict[str, Any]]) -> dict[str, str]:
    return {
        item["PublicIp"]: item.get("AllocationId", "")
        for item in addresses
        if item.get("PublicIp")
    }


def collect_region_inventory(
    factory: ClientFactory,
    *,
    account_id: str,
    account_label: str,
    profile: str,
    region: str,
) -> list[IpRecord]:
    ec2 = factory("ec2", region)
    enis = _describe_enis(ec2)
    instance_ids = {
        (eni.get("Attachment") or {}).get("InstanceId", "")
        for eni in enis
        if (eni.get("Attachment") or {}).get("InstanceId")
    }
    names, types = _instance_details(ec2, instance_ids)
    addresses = list(_paginate(ec2, "describe_addresses", "Addresses"))
    elastic_ips = _elastic_ip_map(addresses)
    records: list[IpRecord] = []
    for eni in enis:
        records.extend(
            _records_from_eni(
                eni,
                account_id=account_id,
                account_label=account_label,
                profile=profile,
                region=region,
                instance_names=names,
                instance_types=types,
                elastic_ips=elastic_ips,
            )
        )

    for address in addresses:
        records.extend(
            _records_from_eip(
                address,
                account_id=account_id,
                account_label=account_label,
                profile=profile,
                region=region,
            )
        )
    return _dedupe(records)


def lookup_region(
    factory: ClientFactory,
    query: Query,
    *,
    account_id: str,
    account_label: str,
    profile: str,
    region: str,
) -> list[IpRecord]:
    if not query.exact:
        inventory = collect_region_inventory(
            factory,
            account_id=account_id,
            account_label=account_label,
            profile=profile,
            region=region,
        )
        return [record for record in inventory if ip_in_query(record.ip, query)]

    ip = query.text
    ec2 = factory("ec2", region)
    filters: list[dict[str, Any]]
    if query.version == 6:
        filters = [{"Name": "ipv6-addresses.ipv6-address", "Values": [ip]}]
        enis = _describe_enis(ec2, filters)
    else:
        enis_by_id: dict[str, dict[str, Any]] = {}
        filter_sets = [
            [{"Name": "addresses.private-ip-address", "Values": [ip]}],
            [{"Name": "private-ip-address", "Values": [ip]}],
            [{"Name": "association.public-ip", "Values": [ip]}],
            [{"Name": "addresses.association.public-ip", "Values": [ip]}],
        ]
        for item in filter_sets:
            for eni in _describe_enis(ec2, item):
                enis_by_id[eni["NetworkInterfaceId"]] = eni
        enis = list(enis_by_id.values())

    instance_ids = {
        (eni.get("Attachment") or {}).get("InstanceId", "")
        for eni in enis
        if (eni.get("Attachment") or {}).get("InstanceId")
    }
    names, types = _instance_details(ec2, instance_ids)
    addresses: list[dict[str, Any]] = []
    if query.version == 4:
        addresses = _lookup_addresses(ec2, ip, enis)
    elastic_ips = _elastic_ip_map(addresses)
    records: list[IpRecord] = []
    for eni in enis:
        records.extend(
            record
            for record in _records_from_eni(
                eni,
                account_id=account_id,
                account_label=account_label,
                profile=profile,
                region=region,
                instance_names=names,
                instance_types=types,
                elastic_ips=elastic_ips,
            )
            if record.ip == ip
        )

    if query.version == 4:
        for address in addresses:
            records.extend(
                record
                for record in _records_from_eip(
                    address,
                    account_id=account_id,
                    account_label=account_label,
                    profile=profile,
                    region=region,
                )
                if record.ip == ip
            )
    return _dedupe(records)


def _lookup_addresses(ec2: Any, ip: str, enis: list[dict[str, Any]]) -> list[dict[str, Any]]:
    public_ips = {ip} if not is_internal_ip(ip) else set()
    for eni in enis:
        top_public = (eni.get("Association") or {}).get("PublicIp", "")
        if top_public:
            public_ips.add(top_public)
        for address in eni.get("PrivateIpAddresses", []) or []:
            associated = (address.get("Association") or {}).get("PublicIp", "")
            if associated:
                public_ips.add(associated)
    if not public_ips:
        return []
    try:
        return ec2.describe_addresses(PublicIps=sorted(public_ips)).get("Addresses", [])
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code not in {"InvalidAddress.NotFound", "InvalidParameterValue"}:
            raise
        return []


def _scan_targets(
    targets: list[AccountTarget],
    regions: list[str] | None,
    workers: int,
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None,
    per_region: Callable[[ClientFactory, AccountTarget, str, str], list[IpRecord]],
) -> Inventory:
    inventory = Inventory(generated_at=datetime.now(timezone.utc).isoformat())
    jobs: list[tuple[AccountTarget, ClientFactory, str, str]] = []

    for target in targets:
        try:
            factory = (client_factory_builder or default_client_factory)(target)
            account_id = target.account_id or resolve_account_id(factory)
            target_regions = regions or list_enabled_regions(factory)
        except (BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound, RuntimeError) as exc:
            inventory.issues.append(ScanIssue(target.label, "-", str(exc)))
            continue

        for region in target_regions:
            jobs.append((target, factory, account_id, region))
            inventory.scanned.append(
                {
                    "account_label": target.label,
                    "account_id": account_id,
                    "region": region,
                    "profile": target.profile,
                }
            )

    def run(job: tuple[AccountTarget, ClientFactory, str, str]) -> tuple[list[IpRecord], ScanIssue | None]:
        target, factory, account_id, region = job
        print(f"扫描 {target.label} / {region}", file=sys.stderr)
        try:
            records = per_region(factory, target, account_id, region)
            return records, None
        except (BotoCoreError, ClientError) as exc:
            return [], ScanIssue(target.label, region, str(exc))

    collected: list[IpRecord] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [pool.submit(run, job) for job in jobs]
        for future in as_completed(futures):
            records, issue = future.result()
            collected.extend(records)
            if issue:
                inventory.issues.append(issue)

    inventory.records = _dedupe(collected)
    return inventory


def build_inventory(
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    workers: int = 12,
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None = None,
) -> Inventory:
    def per_region(factory: ClientFactory, target: AccountTarget, account_id: str, region: str) -> list[IpRecord]:
        return collect_region_inventory(
            factory,
            account_id=account_id,
            account_label=target.label,
            profile=target.profile,
            region=region,
        )

    return _scan_targets(targets, regions, workers, client_factory_builder, per_region)


def live_lookup(
    query: Query,
    targets: list[AccountTarget],
    regions: list[str] | None = None,
    workers: int = 12,
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None = None,
) -> Inventory:
    def per_region(factory: ClientFactory, target: AccountTarget, account_id: str, region: str) -> list[IpRecord]:
        return lookup_region(
            factory,
            query,
            account_id=account_id,
            account_label=target.label,
            profile=target.profile,
            region=region,
        )

    return _scan_targets(targets, regions, workers, client_factory_builder, per_region)


def search_inventory(inventory: Inventory, query: Query) -> list[IpRecord]:
    return [record for record in inventory.records if ip_in_query(record.ip, query)]
