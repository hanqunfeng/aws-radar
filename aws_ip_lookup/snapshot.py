from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from aws_ip_lookup.models import Inventory, IpRecord, ScanIssue

REQUIRED_SNAPSHOT_KEYS = ("ips", "instances", "load_balancers", "frontends", "security_groups", "endpoints")
OLD_SNAPSHOT_ERROR = "这是旧的 IP 清单。请重新执行 aws-radar inventory 生成完整快照。"
RESOURCE_BLOCKS = ("ips", "instances", "load_balancers", "frontends", "security_groups", "endpoints")


def _issue_from_dict(item: dict[str, Any] | ScanIssue, default_account_id: str = "") -> ScanIssue:
    if isinstance(item, ScanIssue):
        if item.account_id or not default_account_id:
            return item
        return ScanIssue(item.account_label, item.region, item.message, default_account_id)
    return ScanIssue(
        account_label=item["account_label"],
        region=item["region"],
        message=item["message"],
        account_id=str(item.get("account_id") or default_account_id),
    )


def _issue_to_dict(item: ScanIssue | dict[str, Any]) -> dict[str, Any]:
    if isinstance(item, ScanIssue):
        data = item.to_dict()
        if item.account_id:
            data["account_id"] = item.account_id
        return data
    return dict(item)


def _default_issue_account_id(accounts: list[dict[str, str]], item: dict[str, Any] | ScanIssue) -> str:
    if isinstance(item, ScanIssue):
        label = item.account_label
        existing = item.account_id
    else:
        label = str(item.get("account_label", ""))
        existing = str(item.get("account_id", ""))
    if existing:
        return existing
    if len(accounts) == 1:
        return str(accounts[0].get("account_id", ""))
    matches = [account for account in accounts if account.get("account_label") == label]
    if len(matches) == 1:
        return str(matches[0].get("account_id", ""))
    return ""


@dataclass
class Snapshot:
    generated_at: str
    accounts: list[dict[str, str]] = field(default_factory=list)
    scanned: list[dict[str, str]] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)
    ips: list[IpRecord] = field(default_factory=list)
    instances: list[dict[str, Any]] = field(default_factory=list)
    load_balancers: list[dict[str, Any]] = field(default_factory=list)
    frontends: list[dict[str, Any]] = field(default_factory=list)
    security_groups: list[dict[str, Any]] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "accounts": list(self.accounts),
            "scanned": list(self.scanned),
            "issues": [_issue_to_dict(issue) for issue in self.issues],
            "ips": [record.to_dict() for record in self.ips],
            "instances": list(self.instances),
            "load_balancers": list(self.load_balancers),
            "frontends": list(self.frontends),
            "security_groups": list(self.security_groups),
            "endpoints": list(self.endpoints),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Snapshot":
        if any(key not in data for key in REQUIRED_SNAPSHOT_KEYS):
            raise ValueError(OLD_SNAPSHOT_ERROR)
        accounts = list(data.get("accounts", []))
        return cls(
            generated_at=data.get("generated_at", ""),
            accounts=accounts,
            scanned=list(data.get("scanned", [])),
            issues=[
                _issue_from_dict(item, _default_issue_account_id(accounts, item))
                for item in data.get("issues", [])
            ],
            ips=[IpRecord.from_dict(item) for item in data.get("ips", [])],
            instances=list(data.get("instances", [])),
            load_balancers=list(data.get("load_balancers", [])),
            frontends=list(data.get("frontends", [])),
            security_groups=list(data.get("security_groups", [])),
            endpoints=list(data.get("endpoints", [])),
        )


def load_snapshot(path: str) -> Snapshot:
    return Snapshot.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def snapshot_inventory(snapshot: Snapshot) -> Inventory:
    return Inventory(
        generated_at=snapshot.generated_at,
        records=list(snapshot.ips),
        scanned=list(snapshot.scanned),
        issues=list(snapshot.issues),
    )


def _parse_generated_at(value: str) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value)


def _should_keep_candidate(
    candidate_at: str,
    candidate_index: int,
    current_at: str,
    current_index: int,
) -> bool:
    candidate_ts = _parse_generated_at(candidate_at)
    current_ts = _parse_generated_at(current_at)
    if candidate_ts is None and current_ts is None:
        return candidate_index >= current_index
    if candidate_ts is None:
        return False
    if current_ts is None:
        return True
    if candidate_ts > current_ts:
        return True
    if candidate_ts < current_ts:
        return False
    return candidate_index >= current_index


def _item_account_id(item: Any) -> str:
    if isinstance(item, dict):
        return str(item.get("account_id", ""))
    return str(getattr(item, "account_id", ""))


def merge_snapshots(snapshots: list[Snapshot], generated_at: str) -> Snapshot:
    winners: dict[str, tuple[int, dict[str, str], Snapshot]] = {}
    order: list[str] = []
    for index, snapshot in enumerate(snapshots):
        for account in snapshot.accounts:
            account_id = account.get("account_id", "")
            if not account_id:
                continue
            if account_id not in winners:
                winners[account_id] = (index, account, snapshot)
                order.append(account_id)
                continue
            current_index, current_account, _current_snapshot = winners[account_id]
            if _should_keep_candidate(
                account.get("generated_at", ""),
                index,
                current_account.get("generated_at", ""),
                current_index,
            ):
                winners[account_id] = (index, account, snapshot)

    accounts: list[dict[str, str]] = []
    scanned: list[dict[str, str]] = []
    issues: list[ScanIssue] = []
    blocks: dict[str, list[Any]] = {name: [] for name in RESOURCE_BLOCKS}
    for account_id in order:
        _index, account, snapshot = winners[account_id]
        accounts.append(dict(account))
        scanned.extend(item for item in snapshot.scanned if item.get("account_id") == account_id)
        issues.extend(issue for issue in snapshot.issues if issue.account_id == account_id)
        for name in RESOURCE_BLOCKS:
            blocks[name].extend(item for item in getattr(snapshot, name) if _item_account_id(item) == account_id)

    winning_ids = set(winners)
    for snapshot in snapshots:
        issues.extend(
            issue
            for issue in snapshot.issues
            if not issue.account_id or issue.account_id not in winning_ids
        )

    return Snapshot(
        generated_at=generated_at,
        accounts=accounts,
        scanned=scanned,
        issues=issues,
        ips=blocks["ips"],
        instances=blocks["instances"],
        load_balancers=blocks["load_balancers"],
        frontends=blocks["frontends"],
        security_groups=blocks["security_groups"],
        endpoints=blocks["endpoints"],
    )
