from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class UrlTarget:
    raw: str
    scheme: str
    host: str
    port: int
    path: str
    is_ip: bool

    @property
    def display(self) -> str:
        default_port = 443 if self.scheme == "https" else 80
        hostport = self.host if self.port == default_port else f"{self.host}:{self.port}"
        return f"{self.scheme}://{hostport}{self.path}"


def parse_url_target(value: str) -> UrlTarget:
    text = value.strip()
    if not text:
        raise ValueError("URL 不能为空")

    candidate = text if "://" in text else f"https://{text}"
    parts = urlsplit(candidate)
    if parts.scheme not in {"http", "https"}:
        raise ValueError(f"只支持 http 或 https 地址: {value}")
    if not parts.hostname:
        raise ValueError(f"无法从地址中识别主机名: {value}")

    host = parts.hostname.rstrip(".").lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"

    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    return UrlTarget(
        raw=value,
        scheme=parts.scheme,
        host=host,
        port=port,
        path=path.split("?", 1)[0] or "/",
        is_ip=is_ip,
    )
