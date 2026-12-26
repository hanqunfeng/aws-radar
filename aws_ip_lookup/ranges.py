from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

AWS_IP_RANGES_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
CACHE_TTL_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class AwsRangeHint:
    prefix: str
    region: str
    service: str
    network_border_group: str

    def to_dict(self) -> dict[str, str]:
        return {
            "prefix": self.prefix,
            "region": self.region,
            "service": self.service,
            "network_border_group": self.network_border_group,
        }


def default_cache_path() -> Path:
    return Path.home() / ".cache" / "aws-ip-lookup" / "ip-ranges.json"


def load_aws_ranges(cache_path: Path | None = None, timeout: int = 20) -> dict[str, Any]:
    path = cache_path or default_cache_path()
    if path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL_SECONDS:
        return json.loads(path.read_text(encoding="utf-8"))

    request = urllib.request.Request(
        AWS_IP_RANGES_URL,
        headers={"User-Agent": "aws-ip-lookup/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        raise

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return payload


def classify_aws_ip(ip: str, ranges: dict[str, Any]) -> list[AwsRangeHint]:
    address = ipaddress.ip_address(ip)
    key = "prefixes" if address.version == 4 else "ipv6_prefixes"
    prefix_field = "ip_prefix" if address.version == 4 else "ipv6_prefix"
    matches: list[tuple[int, AwsRangeHint]] = []

    for item in ranges.get(key, []):
        prefix = item.get(prefix_field)
        if not prefix:
            continue
        network = ipaddress.ip_network(prefix, strict=False)
        if address in network:
            matches.append(
                (
                    network.prefixlen,
                    AwsRangeHint(
                        prefix=prefix,
                        region=item.get("region", ""),
                        service=item.get("service", ""),
                        network_border_group=item.get("network_border_group", ""),
                    ),
                )
            )

    matches.sort(key=lambda pair: pair[0], reverse=True)
    unique: list[AwsRangeHint] = []
    seen: set[tuple[str, str, str]] = set()
    for _, hint in matches:
        marker = (hint.prefix, hint.region, hint.service)
        if marker in seen:
            continue
        seen.add(marker)
        unique.append(hint)
    return unique
