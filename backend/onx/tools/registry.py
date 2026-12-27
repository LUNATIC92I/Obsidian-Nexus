"""Security tool registry (HexStrike-style catalogue, natively enforced).

Each tool declares a typed parameter schema and an argv builder. No shell is ever used: argv lists are passed
straight to the sandbox. Targets are validated against the engagement scope before any execution.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

_PORTS = re.compile(r"^(\d{1,5}(-\d{1,5})?)(,\d{1,5}(-\d{1,5})?)*$")
_TAGS = re.compile(r"^[a-z0-9_,-]{1,200}$")


class ToolParamError(ValueError):
    pass


@dataclass
class Param:
    name: str
    kind: str  # target | enum | int | bool | ports | tags | text
    required: bool = False
    default: Any = None
    choices: list[str] | None = None
    min: int | None = None
    max: int | None = None
    help: str = ""


@dataclass
class Tool:
    key: str
    name: str
    category: str  # recon | scanner | web | network | validation
    description: str
    binary: str
    image: str
    impact: str
    params: list[Param]
    build: Callable[[dict], list[str]]
    parser: str | None = None
    version_args: list[str] = field(default_factory=lambda: ["-version"])
    homepage: str = ""
    needs_output_dir: bool = False
    ok_exit_codes: tuple[int, ...] = (0,)  # exit codes meaning "ran and produced its result"
    writable_paths: tuple[str, ...] = ()  # tmpfs mounts for tools that write state under a read-only root
    memory: str = "768m"
    # "scan": the lab or scan segment (ONX_SANDBOX_NETWORK). "recon": passive tools that query third-party sources and
    # never contact the target; they use ONX_SANDBOX_RECON_NETWORK, which needs Internet egress.
    network: str = "scan"
    # named Docker volumes mounted read-only (volume, path), e.g. the nuclei template set kept up to date by an operator
    data_volumes: tuple[tuple[str, str], ...] = ()
    # "sandbox": ONX runs the argv (docker, kubernetes or local). "pentagi": the run is a PentAGI flow started through the
    # organisation's PentAGI connector; the argv only records what was requested.
    executor: str = "sandbox"

    def schema(self) -> dict:
        return {"key": self.key, "name": self.name, "category": self.category, "description": self.description,
                "impact": self.impact, "binary": self.binary, "image": self.image, "parser": self.parser, "homepage": self.homepage,
                "executor": self.executor,
                "params": [p.__dict__ for p in self.params]}


def validate_params(tool: Tool, params: dict) -> dict:
    out: dict = {}
    known = {p.name for p in tool.params}
    unknown = set(params) - known
    if unknown:
        raise ToolParamError(f"unknown parameters: {', '.join(sorted(unknown))}")
    for p in tool.params:
        v = params.get(p.name, p.default)
        if v is None:
            if p.required:
                raise ToolParamError(f"{p.name} is required")
            continue
        if p.kind == "target":
            from onx.core.scope import ScopeError, normalize_target
            try:
                normalize_target(str(v))
            except ScopeError as e:
                raise ToolParamError(f"{p.name}: {e}") from e
            v = str(v).strip()
        elif p.kind == "enum":
            if v not in (p.choices or []):
                raise ToolParamError(f"{p.name} must be one of {p.choices}")
        elif p.kind == "int":
            try:
                v = int(v)
            except (TypeError, ValueError) as e:
                raise ToolParamError(f"{p.name} must be an integer") from e
            if (p.min is not None and v < p.min) or (p.max is not None and v > p.max):
                raise ToolParamError(f"{p.name} must be between {p.min} and {p.max}")
        elif p.kind == "bool":
            v = bool(v)
        elif p.kind == "ports":
            v = str(v).replace(" ", "")
            if not _PORTS.match(v) or any(int(x) > 65535 for x in re.split(r"[,-]", v)):
                raise ToolParamError(f"{p.name} must be a port list like 22,80,443 or 1-1024")
        elif p.kind == "text":
            v = " ".join(str(v).split())  # one line: no control characters reach a prompt or a log
            if not v or len(v) > (p.max or 2000):
                raise ToolParamError(f"{p.name} must be 1 to {p.max or 2000} characters")
        elif p.kind == "tags":
            v = str(v).lower()
            if not _TAGS.match(v):
                raise ToolParamError(f"{p.name}: invalid tag list")
        out[p.name] = v
    return out


NUCLEI_TEMPLATES_VOLUME = "onx-nuclei-templates"


def _nmap(p: dict) -> list[str]:
    # The sandbox drops NET_RAW: --unprivileged makes nmap use TCP connect for host discovery and scans
    # instead of ICMP echo and raw sockets, which fail there.
    argv = ["nmap", "--unprivileged", "-oX", "-", *(["-Pn"] if p.get("skip_ping") else []), "-T" + str(p.get("timing", 3)),
            "--max-retries", "2"]
    profile = p.get("profile", "top100")
    if profile in ("top100", "top1000"):  # explicit ports replace the top-ports list
        argv += ["-sT"] if p.get("ports") else ["--top-ports", "100" if profile == "top100" else "1000", "-sT"]
    elif profile == "service":
        argv += ["-sT", "-sV", "--version-light"]
    elif profile == "safe_scripts":
        argv += ["-sT", "-sV", "--script", "default and safe"]
    if p.get("ports"):
        argv += ["-p", p["ports"]]
    return [*argv, "--", p["target"]]


def _nuclei(p: dict) -> list[str]:
    argv = ["nuclei", "-jsonl", "-silent", "-disable-update-check", "-no-color", "-rl", str(p.get("rate_limit", 50)), "-u", p["target"],
            "-ud", "/root/nuclei-templates"]  # read-only template volume, see scripts/update-nuclei-templates.sh
    sev = p.get("severity", "medium,high,critical")
    argv += ["-severity", sev]
    # intrusive templates excluded unless explicitly requested (and approved via impact level)
    if not p.get("include_intrusive"):
        argv += ["-etags", "intrusive,dos,fuzz,brute-force"]
    if p.get("tags"):
        argv += ["-tags", p["tags"]]
    return argv


def _httpx(p: dict) -> list[str]:
    return ["httpx", "-json", "-silent", "-title", "-tech-detect", "-status-code", "-web-server", "-no-color",
            "-rl", str(p.get("rate_limit", 20)), "-u", p["target"]]


def _subfinder(p: dict) -> list[str]:
    return ["subfinder", "-silent", "-d", p["target"], *(["-all"] if p.get("all_sources") else [])]


def _amass(p: dict) -> list[str]:
    return ["amass", "enum", "-passive", "-d", p["target"], "-timeout", str(p.get("timeout_minutes", 10))]


def _zap(p: dict) -> list[str]:
    return ["zap-baseline.py", "-t", p["target"], "-J", "report.json", "-I", "-m", str(p.get("minutes", 2))]


def _pentagi(p: dict) -> list[str]:
    return ["pentagi-flow", "--target", p["target"], "--max-minutes", str(p.get("max_minutes", 30)), "--objective", p["objective"]]


def _sslscan(p: dict) -> list[str]:
    return ["sslscan", "--no-colour", "--", p["target"]]


TOOLS: dict[str, Tool] = {t.key: t for t in [
    Tool("nmap", "Nmap", "network", "Port and service discovery (TCP connect scans, safe NSE scripts only).", "nmap",
         "instrumentisto/nmap:latest", "low", [
             Param("target", "target", True, help="IP, CIDR (max /16) or hostname in scope"),
             Param("profile", "enum", default="top100", choices=["top100", "top1000", "service", "safe_scripts"]),
             Param("ports", "ports"), Param("timing", "int", default=3, min=1, max=4), Param("skip_ping", "bool", default=False)],
         _nmap, "nmap", ["--version"], "https://nmap.org"),
    Tool("nuclei", "Nuclei", "scanner", "Template-based vulnerability scanner. Intrusive/DoS/fuzz templates excluded by default.",
         "nuclei", "projectdiscovery/nuclei:latest", "medium", [
             Param("target", "target", True), Param("severity", "tags", default="medium,high,critical"), Param("tags", "tags"),
             Param("rate_limit", "int", default=50, min=1, max=150), Param("include_intrusive", "bool", default=False)],
         _nuclei, "nuclei", ["-version"], "https://github.com/projectdiscovery/nuclei", writable_paths=("/root/.config",),
         data_volumes=((NUCLEI_TEMPLATES_VOLUME, "/root/nuclei-templates"),), memory="2g"),
    Tool("httpx", "httpx", "web", "HTTP probing and technology fingerprinting.", "httpx", "projectdiscovery/httpx:latest", "low",
         [Param("target", "target", True), Param("rate_limit", "int", default=20, min=1, max=100)], _httpx, "httpx", ["-version"],
         "https://github.com/projectdiscovery/httpx", writable_paths=("/root/.config",)),
    Tool("subfinder", "Subfinder", "recon", "Passive subdomain enumeration (third-party sources, no traffic to target).", "subfinder",
         "projectdiscovery/subfinder:latest", "low", [Param("target", "target", True), Param("all_sources", "bool", default=False)],
         _subfinder, "subfinder", ["-version"], "https://github.com/projectdiscovery/subfinder", writable_paths=("/root/.config",),
         network="recon"),
    Tool("amass", "OWASP Amass", "recon", "Passive attack surface mapping.", "amass", "caffix/amass:latest", "low",
         [Param("target", "target", True), Param("timeout_minutes", "int", default=10, min=1, max=60)], _amass, "amass", ["-version"],
         "https://github.com/owasp-amass/amass", writable_paths=("/.config",), network="recon"),
    Tool("zap_baseline", "OWASP ZAP baseline", "web", "Passive ZAP baseline scan (spider + passive rules, no active attacks).",
         "zap-baseline.py", "ghcr.io/zaproxy/zaproxy:stable", "medium",
         [Param("target", "target", True), Param("minutes", "int", default=2, min=1, max=30)], _zap, "zap", ["-h"],
         "https://www.zaproxy.org/docs/docker/baseline-scan/", needs_output_dir=True,
         ok_exit_codes=(0, 1, 2), writable_paths=("/home/zap",), memory="2g"),  # zap: 1 = FAIL alerts, 2 = WARN alerts
    Tool("sslscan", "sslscan", "validation", "TLS configuration assessment.", "sslscan", "shamelesscookie/sslscan:latest", "low",
         [Param("target", "target", True)], _sslscan, None, ["--version"], "https://github.com/rbsec/sslscan"),
    Tool("pentagi_flow", "PentAGI flow", "delegated",
         "Autonomous PentAGI assessment of one in-scope target, through the PentAGI connector. Always needs human approval; "
         "stopped when the engagement closes or the emergency stop is engaged.", "pentagi", "", "high",
         [Param("target", "target", True), Param("objective", "text", True, max=2000, help="What the assessment must establish"),
          Param("max_minutes", "int", default=30, min=5, max=55)],
         _pentagi, None, [], "https://github.com/vxcontrol/pentagi", executor="pentagi"),
]}
