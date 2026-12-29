from __future__ import annotations

from typing import Callable

from aws_ip_lookup.aws_scan import (
    AccountTarget,
    ClientFactory,
    default_client_factory,
    list_enabled_regions,
    live_lookup,
)
from aws_ip_lookup.iputil import is_internal_ip, parse_query
from aws_ip_lookup.models import Inventory
from aws_ip_lookup.ranges import classify_aws_ip, load_aws_ranges


def hinted_regions_for_ip(ip: str) -> list[str]:
    if is_internal_ip(ip):
        return []
    try:
        hints = classify_aws_ip(ip, load_aws_ranges())
    except Exception:  # noqa: BLE001 - range lookup failure should fall back to a full scan
        return []
    regions: list[str] = []
    for hint in hints:
        region = (hint.region or "").strip()
        if region and region != "GLOBAL" and region not in regions:
            regions.append(region)
    return regions


def remaining_regions(
    targets: list[AccountTarget],
    hinted: list[str],
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None,
) -> list[str]:
    remaining: list[str] = []
    for target in targets:
        try:
            factory = (client_factory_builder or default_client_factory)(target)
            enabled = list_enabled_regions(factory)
        except Exception:  # noqa: BLE001
            return []
        for region in enabled:
            if region not in hinted and region not in remaining:
                remaining.append(region)
    return remaining


def merge_inventory(first: Inventory, second: Inventory) -> Inventory:
    return Inventory(
        generated_at=first.generated_at or second.generated_at,
        records=[*first.records, *second.records],
        scanned=[*first.scanned, *second.scanned],
        issues=[*first.issues, *second.issues],
    )


def lookup_ip(
    ip: str,
    targets: list[AccountTarget],
    regions: list[str] | None,
    workers: int,
    client_factory_builder: Callable[[AccountTarget], ClientFactory] | None = None,
    use_ranges: bool = True,
) -> Inventory:
    query = parse_query(ip)
    if regions:
        return live_lookup(
            query,
            targets,
            regions=regions,
            workers=workers,
            client_factory_builder=client_factory_builder,
        )
    hinted = hinted_regions_for_ip(ip) if use_ranges and not is_internal_ip(ip) else []
    if not hinted:
        return live_lookup(
            query,
            targets,
            regions=None,
            workers=workers,
            client_factory_builder=client_factory_builder,
        )
    first = live_lookup(
        query,
        targets,
        regions=hinted,
        workers=workers,
        client_factory_builder=client_factory_builder,
    )
    if first.records:
        return first
    inventories = [first]
    scanned_remaining = False
    listing_failed = False
    for target in targets:
        try:
            factory = (client_factory_builder or default_client_factory)(target)
            enabled = list_enabled_regions(factory)
        except Exception:  # noqa: BLE001
            listing_failed = True
            continue
        remaining = [region for region in enabled if region not in hinted]
        if not remaining:
            continue
        scanned_remaining = True
        inventories.append(
            live_lookup(
                query,
                [target],
                regions=remaining,
                workers=workers,
                client_factory_builder=client_factory_builder,
            )
        )
    if listing_failed and not scanned_remaining:
        inventories.append(
            live_lookup(
                query,
                targets,
                regions=None,
                workers=workers,
                client_factory_builder=client_factory_builder,
            )
        )
    elif not scanned_remaining:
        inventories.append(
            live_lookup(
                query,
                targets,
                regions=None,
                workers=workers,
                client_factory_builder=client_factory_builder,
            )
        )
    merged = inventories[0]
    for item in inventories[1:]:
        merged = merge_inventory(merged, item)
    return merged
