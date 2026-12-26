from __future__ import annotations

import re
from typing import Any


def aws_glob_match(pattern: str, value: str, *, ignore_case: bool) -> bool:
    flags = re.IGNORECASE if ignore_case else 0
    escaped = re.escape(pattern)
    regex = "^" + escaped.replace(r"\*", ".*").replace(r"\?", ".") + "$"
    return re.match(regex, value, flags) is not None


def path_matches(pattern: str, path: str) -> bool:
    return aws_glob_match(pattern, path, ignore_case=False)


def host_matches(pattern: str, host: str) -> bool:
    return aws_glob_match(pattern, host, ignore_case=True)


def _condition_values(condition: dict[str, Any], key: str) -> list[str]:
    config = condition.get(key) or {}
    values = list(config.get("Values") or [])
    values.extend(condition.get("Values") or [])
    return values


def evaluate_rule(rule: dict[str, Any], host: str, path: str) -> str:
    """Return match, miss, or uncertain."""
    if rule.get("IsDefault"):
        return "match"

    uncertain = False
    for condition in rule.get("Conditions", []):
        field = condition.get("Field", "")
        if field == "host-header":
            patterns = _condition_values(condition, "HostHeaderConfig")
            regexes = list((condition.get("HostHeaderConfig") or {}).get("RegexValues") or [])
            host_ok = any(host_matches(pattern, host) for pattern in patterns)
            if regexes:
                host_ok = host_ok or any(re.search(item, host, re.IGNORECASE) for item in regexes)
            if not host_ok:
                return "miss"
        elif field == "path-pattern":
            patterns = _condition_values(condition, "PathPatternConfig")
            regexes = list((condition.get("PathPatternConfig") or {}).get("RegexValues") or [])
            path_ok = any(path_matches(pattern, path) for pattern in patterns)
            if regexes:
                path_ok = path_ok or any(re.search(item, path) for item in regexes)
            if not path_ok:
                return "miss"
        else:
            uncertain = True
    return "uncertain" if uncertain else "match"


def select_listener_rules(rules: list[dict[str, Any]], host: str, path: str) -> dict[str, Any]:
    ordered = sorted(
        [rule for rule in rules if not rule.get("IsDefault")],
        key=lambda item: int(item.get("Priority", "0")),
    )
    default = next((rule for rule in rules if rule.get("IsDefault")), None)
    possible: list[dict[str, Any]] = []
    blocked_by_uncertain = False

    for rule in ordered:
        verdict = evaluate_rule(rule, host, path)
        if verdict == "miss":
            continue
        if verdict == "uncertain":
            blocked_by_uncertain = True
            possible.append(rule)
            continue
        if blocked_by_uncertain:
            possible.append(rule)
            continue
        return {"selected": rule, "possible": [], "used_default": False}

    if blocked_by_uncertain:
        if default:
            possible.append(default)
        return {"selected": None, "possible": possible, "used_default": False}
    return {"selected": default, "possible": [], "used_default": default is not None}
