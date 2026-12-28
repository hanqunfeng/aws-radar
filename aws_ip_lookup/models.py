from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class IpRecord:
    ip: str
    scope: str
    account_id: str
    account_label: str
    region: str
    resource_type: str
    resource_id: str
    profile: str = ""
    instance_id: str = ""
    name: str = ""
    private_ip: str = ""
    interface_type: str = ""
    description: str = ""
    vpc_id: str = ""
    associated: bool = True
    security_groups: tuple[str, ...] = ()
    instance_type: str = ""
    public_ip: str = ""
    public_ip_kind: str = ""
    allocation_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["security_groups"] = list(self.security_groups)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "IpRecord":
        known = {key: data[key] for key in cls.__dataclass_fields__ if key in data}
        groups = known.get("security_groups", ())
        known["security_groups"] = tuple(groups or ())
        return cls(**known)


@dataclass
class ScanIssue:
    account_label: str
    region: str
    message: str
    account_id: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "account_label": self.account_label,
            "region": self.region,
            "message": self.message,
        }


@dataclass
class Inventory:
    generated_at: str
    records: list[IpRecord] = field(default_factory=list)
    scanned: list[dict[str, str]] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "scanned": self.scanned,
            "issues": [issue.to_dict() for issue in self.issues],
            "records": [record.to_dict() for record in self.records],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Inventory":
        return cls(
            generated_at=data.get("generated_at", ""),
            scanned=list(data.get("scanned", [])),
            issues=[ScanIssue(**item) for item in data.get("issues", [])],
            records=[IpRecord.from_dict(item) for item in data.get("records", [])],
        )
