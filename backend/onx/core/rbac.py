"""Role based access control. Permissions are `<module>:<verb>`."""
from __future__ import annotations

MODULES = [
    "overview", "intel", "soc", "incidents", "hunting", "detection", "agents", "missions", "pentest",
    "vulns", "network", "cloud", "forensics", "malware", "automation", "reports", "integrations",
    "tools", "users", "audit", "settings", "assets", "engagements", "approvals",
]
VERBS = ["read", "write", "execute", "approve", "admin"]

ALL_PERMISSIONS = {f"{m}:{v}" for m in MODULES for v in VERBS}


def _p(*items: str) -> set[str]:
    out: set[str] = set()
    for item in items:
        mod, verbs = item.split(":")
        for v in verbs.split(","):
            out.add(f"{mod}:{v}")
    return out


_READ_ALL = {f"{m}:read" for m in MODULES if m not in {"users", "audit", "settings"}}

ROLES: dict[str, set[str]] = {
    "admin": set(ALL_PERMISSIONS),
    "soc_manager": _READ_ALL | _p(
        "soc:write,execute,approve", "incidents:write,approve", "intel:write,execute", "hunting:write,execute",
        "detection:write,execute,approve", "agents:execute", "missions:write,execute,approve", "vulns:write",
        "forensics:write,execute", "malware:write,execute", "automation:write,execute,approve", "reports:write",
        "approvals:approve", "audit:read", "assets:write", "engagements:write,approve", "tools:execute",
        "pentest:write,execute", "network:write", "cloud:write", "integrations:execute"),
    "analyst": _READ_ALL | _p(
        "soc:write,execute", "incidents:write", "intel:write,execute", "hunting:write,execute", "detection:write,execute",
        "agents:execute", "missions:write,execute", "forensics:write,execute", "malware:write,execute",
        "reports:write", "vulns:write", "automation:execute", "assets:write", "network:write", "cloud:write"),
    "pentester": _READ_ALL | _p(
        "pentest:write,execute", "tools:execute", "vulns:write", "engagements:write", "missions:write,execute",
        "agents:execute", "reports:write", "intel:write"),
    "auditor": _READ_ALL | _p("audit:read", "users:read", "settings:read"),
    "viewer": {f"{m}:read" for m in ["overview", "soc", "incidents", "intel", "vulns", "reports"]},
}


def permissions_for(role: str, extra: list[str] | None = None) -> set[str]:
    perms = set(ROLES.get(role, set()))
    for p in extra or []:
        if p in ALL_PERMISSIONS:
            perms.add(p)
    return perms


def has_permission(perms: set[str], required: str) -> bool:
    if required in perms:
        return True
    module = required.split(":")[0]
    return f"{module}:admin" in perms
