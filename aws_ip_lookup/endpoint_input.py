from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

REGION_IN_HOST = re.compile(r"(?:^|\.)([a-z]{2}(?:-[a-z0-9]+)+-\d)\.")


@dataclass(frozen=True)
class EndpointTarget:
    raw: str
    host: str
    port: int | None
    region_hint: str


def parse_endpoint(value: str) -> EndpointTarget:
    text = value.strip()
    if not text:
        raise ValueError("终端节点不能为空")

    host = ""
    port: int | None = None
    lowered = text.lower()

    if lowered.startswith("jdbc:"):
        text = text[5:]
        lowered = text.lower()

    if "://" in text:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
    else:
        hostport = text.split("/")[0]
        if hostport.count(":") == 1:
            host, port_text = hostport.rsplit(":", 1)
            host = host.rstrip(".").lower()
            if not port_text.isdigit():
                raise ValueError(f"无法识别端口: {value}")
            port = int(port_text)
        else:
            host = hostport.rstrip(".").lower()

    if not host or "." not in host:
        raise ValueError(f"无法从输入中识别主机名: {value}")

    region_hint = ""
    matched = REGION_IN_HOST.search(host)
    if matched:
        region_hint = matched.group(1)
    return EndpointTarget(raw=value, host=host, port=port, region_hint=region_hint)
