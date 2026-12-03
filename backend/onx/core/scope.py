"""Scope and rules-of-engagement enforcement.

Every offensive or active operation (scan, probe, exploitation check) must pass `check_operation`.
The checks are deliberately strict: if anything is ambiguous, the operation is refused.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlparse

IMPACT_LEVELS = ["low", "medium", "high", "critical"]
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))*\.?$")


class ScopeError(Exception):
    pass


@dataclass
class ScopeDecision:
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    normalized_target: str = ""
    requires_approval: bool = False


def impact_rank(level: str) -> int:
    try:
        return IMPACT_LEVELS.index(level)
    except ValueError:
        return len(IMPACT_LEVELS)


def normalize_target(target: str) -> tuple[str, str]:
    """Return (kind, value) where kind is ip | cidr | host | url. Raises ScopeError when invalid."""
    t = (target or "").strip()
    if not t or len(t) > 2048 or any(c in t for c in " \t\r\n;|&`$<>\"'\\"):
        raise ScopeError("target is empty or contains forbidden characters")
    if t.startswith("-"):
        raise ScopeError("target cannot start with '-'")
    if "://" in t:
        u = urlparse(t)
        if u.scheme not in {"http", "https"} or not u.hostname:
            raise ScopeError("only http(s) URLs are supported")
        normalize_target(u.hostname)  # validate host part
        return "url", t
    try:
        return "ip", str(ipaddress.ip_address(t))
    except ValueError:
        pass
    try:
        return "cidr", str(ipaddress.ip_network(t, strict=False))
    except ValueError:
        pass
    host = t.lower().rstrip(".")
    if ":" in host:  # host:port
        host, _, port = host.rpartition(":")
        if not port.isdigit() or not 0 < int(port) < 65536:
            raise ScopeError("invalid port")
        try:  # ip:port is an address, matched against IP and CIDR scope entries
            return "ip", str(ipaddress.ip_address(host))
        except ValueError:
            pass
    if not _HOST_RE.match(host):
        raise ScopeError(f"invalid hostname: {t}")
    return "host", host


def host_of(target: str) -> tuple[str, str]:
    kind, value = normalize_target(target)
    if kind == "url":
        hostname = urlparse(value).hostname or ""
        return normalize_target(hostname)
    if kind == "host" and ":" in value:
        return "host", value.split(":")[0]
    return kind, value


def _entry_matches(entry: str, kind: str, value: str) -> bool:
    entry = entry.strip().lower()
    if not entry:
        return False
    if entry.startswith(("http://", "https://")):
        entry = (urlparse(entry).hostname or "").lower()
    if kind in {"ip", "cidr"}:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            return False
        if kind == "ip":
            return ipaddress.ip_address(value) in net
        target_net = ipaddress.ip_network(value)
        return target_net.version == net.version and target_net.subnet_of(net)  # type: ignore[arg-type]
    # host
    if entry.startswith("*."):
        base = entry[2:]
        return value == base or value.endswith("." + base)
    return value == entry


def target_in_scope(target: str, in_scope: list[str], out_of_scope: list[str]) -> ScopeDecision:
    try:
        kind, value = host_of(target)
    except ScopeError as e:
        return ScopeDecision(False, [str(e)])
    if any(_entry_matches(e, kind, value) for e in out_of_scope):
        return ScopeDecision(False, [f"{value} is explicitly out of scope"], value)
    if kind == "cidr":
        net = ipaddress.ip_network(value)
        if net.num_addresses > 65536:
            return ScopeDecision(False, ["network ranges larger than /16 are refused"], value)
        for e in out_of_scope:
            try:
                if net.overlaps(ipaddress.ip_network(e.strip(), strict=False)):
                    return ScopeDecision(False, [f"{value} overlaps out-of-scope range {e}"], value)
            except ValueError:
                continue
    if any(_entry_matches(e, kind, value) for e in in_scope):
        return ScopeDecision(True, [], value)
    return ScopeDecision(False, [f"{value} is not covered by the authorised scope"], value)


def check_operation(engagement, target: str, tool: str, impact: str, now: datetime | None = None) -> ScopeDecision:
    """Full ROE check for an operation against an engagement ORM object (or None)."""
    reasons: list[str] = []
    if engagement is None:
        return ScopeDecision(False, ["no engagement: active operations require an authorised engagement"])
    now = now or datetime.now(UTC)
    if engagement.status != "active":
        reasons.append(f"engagement status is '{engagement.status}', must be 'active'")
    if not engagement.approved_by:
        reasons.append("engagement scope has not been approved")
    if not engagement.authorization_reference:
        reasons.append("engagement has no written authorisation reference")

    def _aware(d):
        return d if d is None or d.tzinfo else d.replace(tzinfo=UTC)
    starts, ends = _aware(engagement.starts_at), _aware(engagement.ends_at)
    if starts and now < starts:
        reasons.append("engagement window has not started")
    if ends and now > ends:
        reasons.append("engagement window has ended")
    if engagement.allowed_tools and tool not in engagement.allowed_tools:
        reasons.append(f"tool '{tool}' is not allowed by the rules of engagement")
    if impact_rank(impact) > impact_rank(engagement.max_impact):
        reasons.append(f"impact '{impact}' exceeds engagement maximum '{engagement.max_impact}'")
    decision = target_in_scope(target, engagement.in_scope or [], engagement.out_of_scope or [])
    reasons.extend(decision.reasons)
    return ScopeDecision(allowed=not reasons, reasons=reasons, normalized_target=decision.normalized_target,
                         requires_approval=impact_rank(impact) >= impact_rank("high"))
